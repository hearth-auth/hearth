pub const BASELINE: &str = "structure/allows.baseline";

use std::collections::BTreeMap;
use std::fmt::Write;

use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Item, ItemMod, LitStr, Meta, Token};

use crate::comments::generated;

pub struct Allow {
    pub line: usize,
    pub lint: String,
}

pub fn find(source: &str) -> Result<Vec<Allow>, String> {
    if generated(source) {
        return Ok(Vec::new());
    }
    let file = syn::parse_file(source).map_err(|error| {
        let start = error.span().start();
        format!("{}:{}: {error}", start.line, start.column + 1)
    })?;
    if includes_only_generated_code(&file.items) {
        return Ok(Vec::new());
    }
    let mut finder = Finder { allows: Vec::new() };
    finder.visit_file(&file);
    Ok(finder.allows)
}

struct Finder {
    allows: Vec<Allow>,
}

impl<'ast> Visit<'ast> for Finder {
    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        let generated = module
            .content
            .as_ref()
            .is_some_and(|(_, items)| includes_only_generated_code(items));
        if !generated {
            visit::visit_item_mod(self, module);
        }
    }

    fn visit_attribute(&mut self, attribute: &'ast Attribute) {
        let line = attribute.pound_token.spans[0].start().line;
        let mut lints = Vec::new();
        suppressed(&attribute.meta, &mut lints);
        self.allows
            .extend(lints.into_iter().map(|lint| Allow { line, lint }));
    }
}

pub fn includes_only_generated_code(items: &[Item]) -> bool {
    !items.is_empty()
        && items.iter().all(|item| {
            let Item::Macro(item) = item else {
                return false;
            };
            item.mac.path.is_ident("include")
                && item
                    .mac
                    .parse_body::<LitStr>()
                    .is_ok_and(|path| path.value().contains("generated/"))
        })
}

fn suppressed(meta: &Meta, lints: &mut Vec<String>) {
    let Meta::List(list) = meta else {
        return;
    };
    let Ok(nested) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) else {
        return;
    };
    if list.path.is_ident("allow") || list.path.is_ident("expect") {
        for item in &nested {
            if let Meta::Path(path) = item {
                lints.push(name(path));
            }
        }
    } else if list.path.is_ident("cfg_attr") {
        for item in nested.iter().skip(1) {
            suppressed(item, lints);
        }
    }
}

fn name(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn fix(lint: &str) -> &'static str {
    match lint {
        "dead_code" => {
            "delete the code the lint reports, or move code only tests use into #[cfg(test)]"
        }
        "clippy::too_many_lines" => "split the function into smaller functions",
        "clippy::unwrap_used" | "clippy::expect_used" => {
            "return the error with `?` (a test may return a Result), or change the types so \
             that the value cannot be missing"
        }
        "clippy::cast_possible_truncation"
        | "clippy::cast_possible_wrap"
        | "clippy::cast_sign_loss"
        | "clippy::cast_precision_loss" => {
            "convert with `T::try_from` and handle the error, or use a type that holds the value"
        }
        "clippy::too_many_arguments" => "pass the related arguments as one struct",
        "clippy::struct_excessive_bools" => "replace the bools with enums that name each state",
        "clippy::needless_pass_by_value" => "take the argument by reference",
        _ => "change the code so that the lint no longer fires",
    }
}

pub fn baseline(files: &[(String, Vec<Allow>)]) -> String {
    let mut counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (file, allows) in files {
        for allow in allows {
            *counts
                .entry((file.as_str(), allow.lint.as_str()))
                .or_default() += 1;
        }
    }
    let mut printed = String::new();
    for ((file, lint), count) in counts {
        let _ = writeln!(printed, "{file} {lint} {count}");
    }
    printed
}

struct Entry {
    number: usize,
    ceiling: usize,
}

pub fn check(files: &[(String, Vec<Allow>)], baseline: &str) -> Vec<String> {
    let (entries, mut problems) = parse_baseline(baseline);
    let mut found: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    for (file, allows) in files {
        for allow in allows {
            found
                .entry((file.as_str(), allow.lint.as_str()))
                .or_default()
                .push(allow.line);
        }
    }
    let mut listed: Vec<(&(String, String), &Entry)> = entries.iter().collect();
    listed.sort_by_key(|(_, entry)| entry.number);
    for ((file, lint), entry) in listed {
        let number = entry.number;
        let ceiling = entry.ceiling;
        let count = found
            .get(&(file.as_str(), lint.as_str()))
            .map_or(0, Vec::len);
        if count == 0 {
            problems.push(format!(
                "{BASELINE}:{number}: {file} has no #[allow({lint})]; delete the line"
            ));
        } else if count < ceiling {
            problems.push(format!(
                "{BASELINE}:{number}: {file} has {count} #[allow({lint})], under its ceiling of \
                 {ceiling}; lower the ceiling to {count}"
            ));
        }
    }
    for (&(file, lint), lines) in &found {
        match entries.get(&(file.to_owned(), lint.to_owned())) {
            None => {
                for line in lines {
                    problems.push(format!("{file}:{line}: #[allow({lint})]; {}", fix(lint)));
                }
            }
            Some(entry) if lines.len() > entry.ceiling => problems.push(format!(
                "{file}: {} #[allow({lint})], over its ceiling of {} in {BASELINE}:{}; {}",
                lines.len(),
                entry.ceiling,
                entry.number,
                fix(lint)
            )),
            Some(_) => {}
        }
    }
    problems
}

fn parse_baseline(text: &str) -> (BTreeMap<(String, String), Entry>, Vec<String>) {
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
            [file, lint, ceiling] => ceiling
                .parse::<usize>()
                .ok()
                .map(|ceiling| (*file, *lint, ceiling)),
            _ => None,
        };
        let Some((file, lint, ceiling)) = parsed else {
            problems.push(format!(
                "{BASELINE}:{number}: expected `<path> <lint> <ceiling>`, found `{row}`"
            ));
            continue;
        };
        let key = (file.to_owned(), lint.to_owned());
        if entries.contains_key(&key) {
            problems.push(format!(
                "{BASELINE}:{number}: {file} {lint} is listed twice"
            ));
            continue;
        }
        entries.insert(key, Entry { number, ceiling });
    }
    (entries, problems)
}

#[cfg(test)]
mod tests {
    use super::{baseline, check, find, Allow};

    fn found(source: &str) -> Vec<(usize, String)> {
        find(source)
            .expect("parses")
            .into_iter()
            .map(|allow| (allow.line, allow.lint))
            .collect()
    }

    fn file(name: &str, allows: &[(usize, &str)]) -> (String, Vec<Allow>) {
        (
            name.to_owned(),
            allows
                .iter()
                .map(|(line, lint)| Allow {
                    line: *line,
                    lint: (*lint).to_owned(),
                })
                .collect(),
        )
    }

    #[test]
    fn finds_each_lint_of_an_outer_allow() {
        let source = "#[allow(dead_code, clippy::too_many_lines)]\nfn a() {}\n";
        assert_eq!(
            found(source),
            vec![
                (1, "dead_code".to_owned()),
                (1, "clippy::too_many_lines".to_owned())
            ]
        );
    }

    #[test]
    fn finds_an_inner_allow_and_one_inside_a_function_body() {
        let source = "#![allow(clippy::unwrap_used)]\nfn a() {\n    #[allow(clippy::cast_sign_loss)]\n    let b = 1;\n}\n";
        assert_eq!(
            found(source),
            vec![
                (1, "clippy::unwrap_used".to_owned()),
                (3, "clippy::cast_sign_loss".to_owned())
            ]
        );
    }

    #[test]
    fn finds_a_multi_line_allow_at_its_first_line() {
        let source = "mod m {\n    #![allow(\n        clippy::cast_precision_loss,\n        clippy::float_cmp,\n    )]\n}\n";
        assert_eq!(
            found(source),
            vec![
                (2, "clippy::cast_precision_loss".to_owned()),
                (2, "clippy::float_cmp".to_owned())
            ]
        );
    }

    #[test]
    fn finds_expect_and_allow_inside_cfg_attr() {
        let source = "#[expect(dead_code, reason = \"x\")]\nstruct A;\n#[cfg_attr(not(test), allow(unused_imports))]\nuse std::fs;\n";
        assert_eq!(
            found(source),
            vec![
                (1, "dead_code".to_owned()),
                (3, "unused_imports".to_owned())
            ]
        );
    }

    #[test]
    fn ignores_other_attributes_and_text_in_strings() {
        let source = "#[derive(Debug)]\n#[deny(clippy::unwrap_used)]\nstruct A;\nconst B: &str = \"#[allow(dead_code)]\";\n";
        assert_eq!(found(source), Vec::<(usize, String)>::new());
    }

    #[test]
    fn skips_a_file_that_only_includes_generated_code() {
        let source = "#![allow(clippy::pedantic)]\n\ninclude!(\"generated/a.rs\");\n";
        assert_eq!(found(source), Vec::<(usize, String)>::new());
    }

    #[test]
    fn skips_a_module_that_only_includes_generated_code() {
        let source = "pub mod a {\n    #[allow(clippy::too_many_lines)]\n    pub mod v1 {\n        include!(\"generated/a.rs\");\n        include!(\"generated/a.serde.rs\");\n    }\n}\n#[allow(dead_code)]\nfn b() {}\n";
        assert_eq!(found(source), vec![(8, "dead_code".to_owned())]);
    }

    #[test]
    fn counts_a_module_that_includes_generated_code_and_has_its_own_items() {
        let source = "#[allow(clippy::too_many_lines)]\nmod v1 {\n    include!(\"generated/a.rs\");\n    fn b() {}\n}\n";
        assert_eq!(
            found(source),
            vec![(1, "clippy::too_many_lines".to_owned())]
        );
    }

    #[test]
    fn skips_a_generated_file() {
        let source = "// This file is @generated by prost-build.\n#[allow(dead_code)]\nstruct A;\n";
        assert_eq!(found(source), Vec::<(usize, String)>::new());
    }

    #[test]
    fn reports_a_file_that_does_not_parse() {
        assert_eq!(
            find("\nfn 1() {}\n").err(),
            Some("2:4: expected identifier".to_owned())
        );
    }

    #[test]
    fn passes_no_allows_and_an_empty_baseline() {
        let problems = check(&[file("src/a.rs", &[])], "");
        assert_eq!(problems, Vec::<String>::new());
    }

    #[test]
    fn flags_each_unlisted_allow() {
        let problems = check(
            &[file("src/a.rs", &[(3, "dead_code"), (9, "dead_code")])],
            "",
        );
        assert_eq!(
            problems,
            vec![
                "src/a.rs:3: #[allow(dead_code)]; delete the code the lint reports, or move \
                 code only tests use into #[cfg(test)]"
                    .to_owned(),
                "src/a.rs:9: #[allow(dead_code)]; delete the code the lint reports, or move \
                 code only tests use into #[cfg(test)]"
                    .to_owned(),
            ]
        );
    }

    #[test]
    fn passes_a_listed_lint_at_its_ceiling() {
        let problems = check(
            &[file("src/a.rs", &[(3, "dead_code"), (9, "dead_code")])],
            "src/a.rs dead_code 2\n",
        );
        assert_eq!(problems, Vec::<String>::new());
    }

    #[test]
    fn flags_a_listed_lint_over_its_ceiling() {
        let problems = check(
            &[file(
                "src/a.rs",
                &[(3, "clippy::too_many_lines"), (9, "clippy::too_many_lines")],
            )],
            "\nsrc/a.rs clippy::too_many_lines 1\n",
        );
        assert_eq!(
            problems,
            vec![
                "src/a.rs: 2 #[allow(clippy::too_many_lines)], over its ceiling of 1 in \
                 structure/allows.baseline:2; split the function into smaller functions"
                    .to_owned()
            ]
        );
    }

    #[test]
    fn flags_a_listed_lint_under_its_ceiling() {
        let problems = check(
            &[file("src/a.rs", &[(3, "dead_code")])],
            "src/a.rs dead_code 2\n",
        );
        assert_eq!(
            problems,
            vec![
                "structure/allows.baseline:1: src/a.rs has 1 #[allow(dead_code)], under its \
                 ceiling of 2; lower the ceiling to 1"
                    .to_owned()
            ]
        );
    }

    #[test]
    fn flags_a_listed_lint_with_no_allows_left() {
        let problems = check(&[file("src/a.rs", &[])], "src/a.rs dead_code 2\n");
        assert_eq!(
            problems,
            vec![
                "structure/allows.baseline:1: src/a.rs has no #[allow(dead_code)]; delete the \
                 line"
                    .to_owned()
            ]
        );
    }

    #[test]
    fn flags_a_line_that_is_not_a_path_a_lint_and_a_ceiling() {
        let problems = check(
            &[file("src/a.rs", &[])],
            "src/a.rs dead_code\nsrc/a.rs dead_code many\n",
        );
        assert_eq!(
            problems,
            vec![
                "structure/allows.baseline:1: expected `<path> <lint> <ceiling>`, found \
                 `src/a.rs dead_code`"
                    .to_owned(),
                "structure/allows.baseline:2: expected `<path> <lint> <ceiling>`, found \
                 `src/a.rs dead_code many`"
                    .to_owned(),
            ]
        );
    }

    #[test]
    fn flags_a_pair_listed_twice() {
        let problems = check(
            &[file("src/a.rs", &[(3, "dead_code")])],
            "src/a.rs dead_code 1\nsrc/a.rs dead_code 1\n",
        );
        assert_eq!(
            problems,
            vec!["structure/allows.baseline:2: src/a.rs dead_code is listed twice".to_owned()]
        );
    }

    #[test]
    fn names_a_generic_fix_for_a_lint_without_its_own_hint() {
        let problems = check(&[file("src/a.rs", &[(4, "clippy::float_cmp")])], "");
        assert_eq!(
            problems,
            vec![
                "src/a.rs:4: #[allow(clippy::float_cmp)]; change the code so that the lint \
                 no longer fires"
                    .to_owned()
            ]
        );
    }

    #[test]
    fn prints_a_baseline_that_the_check_passes() {
        let files = [
            file("src/b.rs", &[(1, "dead_code")]),
            file(
                "src/a.rs",
                &[
                    (2, "dead_code"),
                    (5, "clippy::unwrap_used"),
                    (8, "dead_code"),
                ],
            ),
        ];
        let printed = baseline(&files);
        assert_eq!(
            printed,
            "src/a.rs clippy::unwrap_used 1\nsrc/a.rs dead_code 2\nsrc/b.rs dead_code 1\n"
        );
        assert_eq!(check(&files, &printed), Vec::<String>::new());
    }
}
