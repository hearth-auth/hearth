use std::collections::{BTreeMap, BTreeSet};

use toml_edit::{DocumentMut, Item, TableLike};

use crate::layers;

const ALLOWS: &str = "structure/allows.baseline";
const CEILINGS: [&str; 2] = [crate::sizes::BASELINE, crate::mod_files::BASELINE];
const SLEEPS: &str = "structure/test-sleeps.baseline";
const ADMIN_CHECK: &str = "structure/admin-check.baseline";
const OWNERS: [&str; 2] = [crate::SPAWN_OWNERS, crate::JSON_OWNERS];
const ENFORCED: [&str; 2] = [crate::ENFORCED_PATHS, crate::JSON_PATHS];
const MANIFESTS: [&str; 5] = [
    "Cargo.toml",
    "simulation/Cargo.toml",
    "test-support/Cargo.toml",
    "verification/Cargo.toml",
    "xtask/Cargo.toml",
];
const CLIPPY: &str = "clippy.toml";
const DENY: &str = "deny.toml";
const MAKEFILE: &str = "Makefile";
const WORKFLOW: &str = ".github/workflows/ci.yml";
const WORKFLOW_GATES: [&str; 2] = ["make structure-check", "make weaker-check"];
const LEVELS: [&str; 4] = ["allow", "warn", "deny", "forbid"];

pub trait Tree {
    fn read(&self, file: &str) -> Result<String, String>;
    fn lint_attributes(&self) -> Result<Vec<String>, String>;
}

pub fn check(base: &dyn Tree, head: &dyn Tree) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    let pair = |file: &str| Ok::<_, String>((base.read(file)?, head.read(file)?));

    let (old, new) = pair(ALLOWS)?;
    problems.extend(raised(ALLOWS, &lint_totals(&old), &lint_totals(&new)));
    for file in CEILINGS {
        let (old, new) = pair(file)?;
        problems.extend(raised(file, &ceilings(&old), &ceilings(&new)));
    }
    let (old, new) = pair(SLEEPS)?;
    problems.extend(added(SLEEPS, &sleeps(&old), &sleeps(&new)));
    let (old, new) = pair(ADMIN_CHECK)?;
    if !old.is_empty() {
        problems.extend(added(ADMIN_CHECK, &line_set(&old), &line_set(&new)));
    }
    for file in OWNERS {
        let (old, new) = pair(file)?;
        problems.extend(uncovered(&new, &old).map(|line| format!("{file}: {line} is new")));
    }
    for file in ENFORCED {
        let (old, new) = pair(file)?;
        problems.extend(uncovered(&old, &new).map(|line| format!("{file}: {line} is gone")));
    }
    let (old, new) = pair(layers::TABLE)?;
    problems.extend(
        layers::newly_allowed(&old, &new)
            .into_iter()
            .map(|(from, to)| format!("{}: {from} may now use {to}", layers::TABLE)),
    );
    for file in MANIFESTS {
        let (old, new) = pair(file)?;
        problems.extend(lint_levels(file, &parse(file, &old)?, &parse(file, &new)?));
    }
    let (old, new) = pair(CLIPPY)?;
    problems.extend(clippy(&parse(CLIPPY, &old)?, &parse(CLIPPY, &new)?));
    let (old, new) = pair(DENY)?;
    problems.extend(deny(&parse(DENY, &old)?, &parse(DENY, &new)?));
    let (old, new) = pair(MAKEFILE)?;
    problems.extend(removed(MAKEFILE, &xtask_checks(&old), &xtask_checks(&new)));
    let (old, new) = pair(WORKFLOW)?;
    problems.extend(removed(WORKFLOW, &gates(&old), &gates(&new)));

    let old = lint_attribute_counts(&base.lint_attributes()?);
    let new = lint_attribute_counts(&head.lint_attributes()?);
    problems.extend(old.iter().filter_map(|(lint, before)| {
        let after = new.get(lint).copied().unwrap_or(0);
        (after < *before).then(|| format!("src/: #![{lint}] was in {before} place(s), now {after}"))
    }));
    Ok(problems)
}

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|line| !line.is_empty())
}

fn line_set(text: &str) -> BTreeSet<String> {
    lines(text).map(str::to_owned).collect()
}

fn lint_totals(text: &str) -> BTreeMap<String, usize> {
    let mut totals = BTreeMap::new();
    for line in lines(text) {
        if let [_, lint, count] = line.split_whitespace().collect::<Vec<_>>().as_slice() {
            *totals.entry((*lint).to_owned()).or_insert(0) += count.parse().unwrap_or(0);
        }
    }
    totals
}

fn ceilings(text: &str) -> BTreeMap<String, usize> {
    lines(text)
        .filter_map(|line| line.split_once(char::is_whitespace))
        .map(|(file, count)| (file.to_owned(), count.trim().parse().unwrap_or(0)))
        .collect()
}

fn raised(file: &str, old: &BTreeMap<String, usize>, new: &BTreeMap<String, usize>) -> Vec<String> {
    new.iter()
        .filter_map(|(key, after)| {
            let before = old.get(key).copied().unwrap_or(0);
            (*after > before).then(|| format!("{file}: {key} goes from {before} to {after}"))
        })
        .collect()
}

fn sleeps(text: &str) -> BTreeSet<String> {
    lines(text)
        .map(|line| {
            line.split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

fn added(file: &str, old: &BTreeSet<String>, new: &BTreeSet<String>) -> Vec<String> {
    new.difference(old)
        .map(|entry| format!("{file}: {entry} is new"))
        .collect()
}

fn removed(file: &str, old: &BTreeSet<String>, new: &BTreeSet<String>) -> Vec<String> {
    old.difference(new)
        .map(|entry| format!("{file}: {entry} is gone"))
        .collect()
}

fn uncovered<'a>(wanted: &'a str, given: &'a str) -> impl Iterator<Item = &'a str> {
    lines(wanted).filter(|path| !lines(given).any(|prefix| covers(prefix, path)))
}

fn covers(prefix: &str, path: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    path.trim_end_matches('/')
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn parse(file: &str, text: &str) -> Result<DocumentMut, String> {
    text.parse()
        .map_err(|error: toml_edit::TomlError| format!("{file}: {error}"))
}

fn table<'a>(document: &'a dyn TableLike, path: &[&str]) -> Option<&'a dyn TableLike> {
    path.iter().try_fold(document, |table, key| {
        table.get(key).and_then(Item::as_table_like)
    })
}

fn rank(level: &str) -> usize {
    LEVELS
        .iter()
        .position(|known| *known == level)
        .unwrap_or_default()
}

fn levels(document: &DocumentMut) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    for prefix in [&["lints"][..], &["workspace", "lints"][..]] {
        let Some(tools) = table(document.as_table(), prefix) else {
            continue;
        };
        for (tool, lints) in tools.iter() {
            let Some(lints) = lints.as_table_like() else {
                continue;
            };
            for (lint, item) in lints.iter() {
                let level = item.as_str().or_else(|| {
                    item.as_table_like()
                        .and_then(|item| item.get("level"))
                        .and_then(Item::as_str)
                });
                if let Some(level) = level {
                    found.insert(
                        format!("{}.{tool}.{lint}", prefix.join(".")),
                        level.to_owned(),
                    );
                }
            }
        }
    }
    found
}

fn inherits(document: &DocumentMut) -> bool {
    table(document.as_table(), &["lints"])
        .and_then(|lints| lints.get("workspace"))
        .and_then(Item::as_bool)
        .unwrap_or(false)
}

fn lint_levels(file: &str, old: &DocumentMut, new: &DocumentMut) -> Vec<String> {
    let (before, after) = (levels(old), levels(new));
    let mut problems = Vec::new();
    for (lint, level) in &before {
        match after.get(lint) {
            Some(now) if rank(now) < rank(level) => {
                problems.push(format!("{file}: {lint} goes from {level} to {now}"));
            }
            None if rank(level) > 0 => {
                problems.push(format!("{file}: {lint} = \"{level}\" is gone"));
            }
            _ => {}
        }
    }
    for (lint, level) in &after {
        if rank(level) == 0 && !before.contains_key(lint) {
            problems.push(format!("{file}: {lint} = \"{level}\" is new"));
        }
    }
    if inherits(old) && !inherits(new) {
        problems.push(format!("{file}: lints.workspace = true is gone"));
    }
    problems
}

fn clippy(old: &DocumentMut, new: &DocumentMut) -> Vec<String> {
    let mut problems = Vec::new();
    for (key, item) in old.iter().filter(|(key, _)| key.starts_with("disallowed-")) {
        let now = names(new.get(key), "path");
        problems.extend(
            names(Some(item), "path")
                .difference(&now)
                .map(|path| format!("{CLIPPY}: {key} no longer has {path}")),
        );
    }
    for (key, item) in new.iter() {
        let before = old.get(key);
        if let Some(limit) = item.as_integer() {
            let known = before.and_then(Item::as_integer);
            if known.is_none_or(|known| limit > known) {
                let known =
                    known.map_or_else(|| "the default".to_owned(), |known| known.to_string());
                problems.push(format!("{CLIPPY}: {key} goes from {known} to {limit}"));
            }
        }
        let was_on = before.and_then(Item::as_bool).unwrap_or(false);
        if key.starts_with("allow") && item.as_bool() == Some(true) && !was_on {
            problems.push(format!("{CLIPPY}: {key} = true is new"));
        }
    }
    problems
}

fn deny(old: &DocumentMut, new: &DocumentMut) -> Vec<String> {
    let bans = |document: &DocumentMut| -> BTreeMap<String, BTreeSet<String>> {
        let list = table(document.as_table(), &["bans"]).and_then(|bans| bans.get("deny"));
        entries(list)
            .into_iter()
            .filter_map(|entry| {
                let name = entry.get("name").or_else(|| entry.get("crate"))?.as_str()?;
                Some((name.to_owned(), names(entry.get("wrappers"), "name")))
            })
            .collect()
    };
    let (before, after) = (bans(old), bans(new));
    let mut problems = Vec::new();
    for (name, wrappers) in &before {
        let Some(now) = after.get(name) else {
            problems.push(format!("{DENY}: the ban on {name} is gone"));
            continue;
        };
        if wrappers.is_empty() && !now.is_empty() {
            problems.push(format!("{DENY}: the ban on {name} now has wrappers"));
        } else {
            problems.extend(
                now.difference(wrappers)
                    .map(|wrapper| format!("{DENY}: {wrapper} may now use {name}")),
            );
        }
    }
    problems
}

fn entries(item: Option<&Item>) -> Vec<&dyn TableLike> {
    match item {
        Some(Item::ArrayOfTables(tables)) => {
            tables.iter().map(|table| table as &dyn TableLike).collect()
        }
        Some(item) => item
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|value| value.as_inline_table())
            .map(|table| table as &dyn TableLike)
            .collect(),
        None => Vec::new(),
    }
}

fn names(item: Option<&Item>, key: &str) -> BTreeSet<String> {
    let plain = item
        .and_then(Item::as_array)
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str());
    let tables = entries(item)
        .into_iter()
        .filter_map(|entry| entry.get(key)?.as_str());
    plain.chain(tables).map(str::to_owned).collect()
}

fn xtask_checks(makefile: &str) -> BTreeSet<String> {
    lines(makefile)
        .filter_map(|line| line.split_once("xtask -- "))
        .map(|(_, rest)| rest.split_whitespace().take(2).collect::<Vec<_>>())
        .filter(|command| command.last() == Some(&"check"))
        .map(|command| format!("xtask {}", command.join(" ")))
        .collect()
}

fn gates(workflow: &str) -> BTreeSet<String> {
    WORKFLOW_GATES
        .into_iter()
        .filter(|gate| {
            lines(workflow)
                .filter(|line| !line.starts_with('#') && !line.contains("name:"))
                .any(|line| line.contains(gate))
        })
        .map(str::to_owned)
        .collect()
}

fn lint_attribute_counts(attributes: &[String]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for attribute in attributes {
        let text = attribute.trim().trim_start_matches(['#', '!', '[']);
        let Some((level, rest)) = text.split_once('(') else {
            continue;
        };
        let lints = rest.split(')').next().unwrap_or_default();
        for lint in lints.split(',').map(str::trim).filter(|l| !l.is_empty()) {
            *counts.entry(format!("{level}({lint})")).or_insert(0) += 1;
        }
    }
    counts
}

#[cfg(test)]
mod tests;
