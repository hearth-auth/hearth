mod allows;
mod blocking;
mod comments;
mod errors;
mod json_values;
mod layers;
mod locks;
mod mod_files;
mod sizes;
mod spawns;
mod weaker;

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const ENFORCED_PATHS: &str = "structure/comments.paths";
const SPAWN_OWNERS: &str = "structure/spawn.owners";
const JSON_PATHS: &str = "structure/json-value.paths";
const JSON_OWNERS: &str = "structure/json-value.owners";
const PRODUCTION_CODE: &str = "src";

const USAGE: &str = "usage:
  cargo run -q -p xtask -- comments check
  cargo run -q -p xtask -- comments strip <path>...
  cargo run -q -p xtask -- spawns check
  cargo run -q -p xtask -- blocking check
  cargo run -q -p xtask -- layers check
  cargo run -q -p xtask -- json check
  cargo run -q -p xtask -- sizes check
  cargo run -q -p xtask -- errors check
  cargo run -q -p xtask -- locks check
  cargo run -q -p xtask -- mod-rs check
  cargo run -q -p xtask -- mod-rs baseline
  cargo run -q -p xtask -- allows check
  cargo run -q -p xtask -- allows baseline
  cargo run -q -p xtask -- weaker check <base>";

const GUIDANCE: &str =
    "Hearth bans comments, doc comments included (https://github.com/hearth-auth/hearth/issues/1017).
Delete each comment above. If the code is unclear without it, make the code clear:
rename, extract a function, add a type, or add a test.
Do not move the text into a #[doc] attribute, a string, or a log message.
A comment may stay only if it is a plain comment (// or /* */) that starts with
  - SAFETY: and the next statement has unsafe, or
  - INVARIANT: and the next statement can panic (unwrap, expect, assert), or has
    a lock or an atomic step.
To delete every banned comment under a path:
  cargo run -q -p xtask -- comments strip <path>
strip does not remove #[doc = ...] attributes. Delete them by hand.";

const SPAWN_GUIDANCE: &str =
    "Production code starts a tokio task only in a file listed in structure/spawn.owners
(https://github.com/hearth-auth/hearth/issues/1017). Each kind of background work has one owner.
Hand the work to its owner through the owner's method, for example
BackchannelLogoutDispatcher::send, or add a new owner file to the list in a reviewed change.
Not checked: #[cfg(test)] items and test modules, tests/, simulation/, benches/, examples/,
spawn_blocking and std::thread::spawn.";

const BLOCKING_GUIDANCE: &str =
    "Protocol code (src/protocol/) never runs work on the blocking pool itself and never touches the
synchronous IdentityEngine, its domain traits (src/identity/api/) or the identity prelude
(https://github.com/hearth-auth/hearth/issues/1017).
Call the identity engine through IdentityFacade (src/identity/facade.rs), the `identity` field of
AppState and WebState, and .await the call: it runs the engine method on the blocking pool and
turns a panic into an IdentityError. validate_token, get_session, get_user and get_user_by_email
stay synchronous there because they are the hot path.
A helper takes `identity: &IdentityFacade`, never the engine.
If the facade lacks an engine method, add one line for it to the list in src/identity/facade.rs.
Other blocking work goes through the async method of its owner, outside src/protocol/.
Not checked: #[cfg(test)] items and test modules, and files outside src/protocol/.";

const LAYER_GUIDANCE: &str = "A module uses only the modules below it in structure/layers
(https://github.com/hearth-auth/hearth/issues/1017). Every module may use core. A lateral pair such
as `identity -> rbac` lets the first module use the second, never the reverse.
To fix a finding:
  - import the item from a module you may use; the message names one when the item is
    re-exported there;
  - move a plain type down into core (or into the lower module that owns it) and re-export it
    from its old place;
  - when lower code must call upper code, define a trait in the lower module, implement it in
    the upper module, and wire the two together in src/main.rs;
  - move code that assembles several modules up into config.
Not checked: #[cfg(test)] items and test modules, src/main.rs and the modules it declares,
tests/, simulation/, benches/, examples/.";
const JSON_GUIDANCE: &str =
    "Code in the paths listed in structure/json-value.paths never handles untyped JSON: no
serde_json::Value, serde_json::Map, json!, to_value or from_value
(https://github.com/hearth-auth/hearth/issues/1017). Pick the type by what the JSON is:
  - JSON with a known shape (OIDC, OAuth, IdP and provider responses, webhook payloads, stored
    records, Hearth's own API bodies): a struct or enum with #[derive(Serialize, Deserialize)].
    A field that takes several JSON shapes is an #[serde(untagged)] enum.
  - Claims whose names or values an operator, a webhook or a caller chooses: CustomClaims and
    ClaimValue in src/core/claims.rs (hearth::core).
  - Audit metadata: a #[derive(Serialize)] struct passed to AuditMetadata::of
    (src/audit/context.rs); add fields with AuditMetadata::with.
Only the files listed in structure/json-value.owners may hold untyped JSON; add one only in a
reviewed change.
Not checked: #[cfg(test)] items and test modules, tests/, and paths not listed.";

const SIZE_GUIDANCE: &str = "A Rust file under src/ holds at most 1,500 lines, tests included
(https://github.com/hearth-auth/hearth/issues/1017).
Split a file that grows past the cap by topic into sibling files: foo.rs keeps the mod
declarations and the items the topics share, foo/<topic>.rs holds one topic each. A mod.rs holds
only trait definitions, re-exports and module declarations. Move an inline #[cfg(test)] mod tests
into its own tests.rs next to the file.
structure/file-size.baseline lists the files that were over the cap when the check came in, each
with its ceiling. A listed file may not grow past its ceiling; lower the ceiling when it shrinks,
and delete its line once it is at or under the cap. Do not add a line except in a reviewed change.
Counted: every tracked .rs file under src/, physical lines.";

const ERROR_GUIDANCE: &str =
    "A public error enum in src/ (a pub enum whose name ends in Error) carries
#[non_exhaustive] (https://github.com/hearth-auth/hearth/issues/1017). Each layer defines its own
error enum, and a new variant must not break the code that matches on it in another crate.
Add #[non_exhaustive] above the enum. A match on it outside the hearth crate then needs a
wildcard arm.
Not checked: pub(crate) and private enums, enums inside a function or a #[cfg(test)] module, and
@generated files.";

const LOCK_GUIDANCE: &str =
    "A panic poisons the std lock that it leaves. Code in src/ takes a lock only through the helpers
in src/core/locks.rs, so that each lock has one of two answers to that:
  - lock_unpoisoned(), read_unpoisoned(), write_unpoisoned(), or lock_or_reset(): the data is
    whole after each step (a cache, a claim map, a counter). The lock is taken after a panic too,
    also by cleanups.
  - lock_or_refuse(): a panic can leave the data half written (the write-ahead log, the key file,
    the memtable, a flush). The caller gets an error until a restart, and /readyz must say so:
    storage locks are listed in EmbeddedStorageEngine::wal_for_a_write.
Not checked: tokio locks (.lock().await), stdin, stdout and stderr, and #[cfg(test)] code.";

const MOD_RS_GUIDANCE: &str =
    "A mod.rs under src/ holds only module declarations (mod a;), use items and re-exports,
and trait definitions (https://github.com/hearth-auth/hearth/issues/1017). Everything else is
implementation: fn, impl, struct, enum, const, static, type, macro, and an inline mod with a body.
Move each such item into a sibling file of the mod.rs, named for its topic (a type and its impl
blocks go together), declare that file with mod, and re-export the items the module's users need
with pub use, so that their paths stay the same. Move an inline #[cfg(test)] mod tests into its
own tests.rs. An inline mod whose only items are include!(\"...generated/...\") calls may stay.
structure/mod-rs.baseline lists the mod.rs files that held implementation when the check came in,
each with its item count as the ceiling. A file may not go over its ceiling, and no line may be
added. When a move leaves fewer items, lower the ceiling to the new count, or delete the line
when none are left (cargo run -q -p xtask -- mod-rs baseline prints the current counts).";

const ALLOW_GUIDANCE: &str = "Hearth code fixes what a lint reports; it does not silence the lint
(https://github.com/hearth-auth/hearth/issues/1017). Each #[allow(...)], #[expect(...)] and
allow(...) inside #[cfg_attr(...)] counts once per lint it names, in every tracked .rs file.
Not counted: @generated files, and a file or mod whose only items are include!(\"...generated/...\")
calls, because Hearth does not write that code.
structure/allows.baseline lists the allows that were in the tree when the check came in: one line
per file and lint, with its count as the ceiling. A file may not go over a ceiling, and may not add
an allow for a lint it has no line for. When you fix allows, lower the ceiling to the new count,
and delete the line at zero. Do not add a line or raise a ceiling except in a reviewed change.
To print the baseline for the tree as it is now:
  cargo run -q -p xtask -- allows baseline";

const WEAKER_GUIDANCE: &str =
    "This change makes a structure check weaker than it is on the base branch
(https://github.com/hearth-auth/hearth/issues/1017). Fix the code so that the check passes as it is.
If the check itself must change, stop and ask the owner: the owner puts the label weaker-check-ok
on the pull request and runs the failed job again. An agent does not put the label on.
Compared: structure/, the lint tables of the workspace crates, clippy.toml, the bans in deny.toml,
the xtask checks in the Makefile, the check steps in ci.yml, and the deny and forbid attributes in
src/. Not compared: the code of the checks in xtask/, which needs a reviewer.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["comments", "check"] => check_comments(),
        ["comments", "strip", paths @ ..] if !paths.is_empty() => strip_comments(paths),
        ["spawns", "check"] => check_spawns(),
        ["blocking", "check"] => check_blocking(),
        ["layers", "check"] => check_layers(),
        ["json", "check"] => check_json_values(),
        ["sizes", "check"] => check_sizes(),
        ["errors", "check"] => check_errors(),
        ["locks", "check"] => check_locks(),
        ["mod-rs", "check"] => check_mod_files(),
        ["mod-rs", "baseline"] => print_mod_files_baseline(),
        ["allows", "check"] => check_allows(),
        ["allows", "baseline"] => print_allows_baseline(),
        ["weaker", "check", base] => check_weaker(base),
        _ => Err(USAGE.to_owned()),
    };
    match result {
        Ok(code) => code,
        Err(message) => {
            writeln!(io::stderr(), "{message}").ok();
            ExitCode::from(2)
        }
    }
}

fn check_comments() -> Result<ExitCode, String> {
    let root = repo_root()?;
    let enforced = fs::read_to_string(root.join(ENFORCED_PATHS))
        .map_err(|error| format!("{ENFORCED_PATHS}: {error}"))?;
    let paths: Vec<&str> = enforced
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let mut out = io::stdout().lock();
    let mut count = 0;
    for file in rust_files(&root, &paths)? {
        let source = read(&root, &file)?;
        for finding in comments::check(&source) {
            count += 1;
            writeln!(out, "{file}:{}: {}", finding.line, finding.text)
                .map_err(|e| e.to_string())?;
        }
    }
    if count == 0 {
        return Ok(ExitCode::SUCCESS);
    }
    writeln!(
        out,
        "\n{count} banned comment(s) in the paths listed in {ENFORCED_PATHS}.\n\n{GUIDANCE}"
    )
    .map_err(|e| e.to_string())?;
    Ok(ExitCode::FAILURE)
}

fn check_spawns() -> Result<ExitCode, String> {
    let root = repo_root()?;
    let owners_file = fs::read_to_string(root.join(SPAWN_OWNERS))
        .map_err(|error| format!("{SPAWN_OWNERS}: {error}"))?;
    let owners: Vec<&str> = owners_file
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let files = rust_files(&root, &[PRODUCTION_CODE])?;
    let mut scans = Vec::new();
    for file in files {
        let scan = spawns::scan(&read(&root, &file)?);
        scans.push((file, scan));
    }
    let test_paths: Vec<String> = scans
        .iter()
        .flat_map(|(file, scan)| spawns::test_paths(file, &scan.test_modules))
        .collect();
    let test_paths: Vec<&str> = test_paths.iter().map(String::as_str).collect();
    let owner_list = owners.join(", ");
    let mut out = io::stdout().lock();
    let mut count = 0;
    for owner in &owners {
        if !scans.iter().any(|(file, _)| spawns::listed(file, &[owner])) {
            count += 1;
            writeln!(
                out,
                "{SPAWN_OWNERS}: {owner} names no file under {PRODUCTION_CODE}/"
            )
            .map_err(|e| e.to_string())?;
        }
    }
    for (file, scan) in &scans {
        if spawns::listed(file, &owners) || spawns::listed(file, &test_paths) {
            continue;
        }
        for finding in &scan.findings {
            count += 1;
            writeln!(
                out,
                "{file}:{}: {} outside a task owner; hand the work to an owner in \
                 {SPAWN_OWNERS} ({owner_list})",
                finding.line, finding.form
            )
            .map_err(|e| e.to_string())?;
        }
    }
    if count == 0 {
        return Ok(ExitCode::SUCCESS);
    }
    writeln!(out, "\n{count} problem(s).\n\n{SPAWN_GUIDANCE}").map_err(|e| e.to_string())?;
    Ok(ExitCode::FAILURE)
}

fn check_blocking() -> Result<ExitCode, String> {
    let root = repo_root()?;
    let api = rust_files(&root, &[blocking::ENGINE_TRAITS])?
        .iter()
        .map(|file| read(&root, file))
        .collect::<Result<Vec<_>, _>>()?;
    let banned = blocking::banned(&api.iter().map(String::as_str).collect::<Vec<_>>());
    let mut scans = Vec::new();
    for file in rust_files(&root, &[PRODUCTION_CODE])? {
        let scan = blocking::scan(&read(&root, &file)?, &banned);
        scans.push((file, scan));
    }
    let test_paths: Vec<String> = scans
        .iter()
        .flat_map(|(file, scan)| spawns::test_paths(file, &scan.test_modules))
        .collect();
    let test_paths: Vec<&str> = test_paths.iter().map(String::as_str).collect();
    let mut out = io::stdout().lock();
    let mut count = 0;
    for (file, scan) in &scans {
        if !blocking::checked(file) || spawns::listed(file, &test_paths) {
            continue;
        }
        for finding in &scan.findings {
            count += 1;
            writeln!(
                out,
                "{file}:{}: {} in protocol code; call the async IdentityFacade \
                 (src/identity/facade.rs) or the owner of the work instead",
                finding.line, finding.form
            )
            .map_err(|e| e.to_string())?;
        }
    }
    if count == 0 {
        return Ok(ExitCode::SUCCESS);
    }
    writeln!(out, "\n{count} problem(s).\n\n{BLOCKING_GUIDANCE}").map_err(|e| e.to_string())?;
    Ok(ExitCode::FAILURE)
}

fn check_locks() -> Result<ExitCode, String> {
    let root = repo_root()?;
    let mut scans = Vec::new();
    for file in rust_files(&root, &[PRODUCTION_CODE])? {
        let scan = locks::scan(&read(&root, &file)?);
        scans.push((file, scan));
    }
    let test_paths: Vec<String> = scans
        .iter()
        .flat_map(|(file, scan)| spawns::test_paths(file, &scan.test_modules))
        .collect();
    let test_paths: Vec<&str> = test_paths.iter().map(String::as_str).collect();
    let mut out = io::stdout().lock();
    let mut count = 0;
    for (file, scan) in &scans {
        if file == locks::HELPERS || spawns::listed(file, &test_paths) {
            continue;
        }
        for finding in &scan.findings {
            count += 1;
            writeln!(
                out,
                "{file}:{}: {} on a std lock; use a helper from {}",
                finding.line,
                finding.form,
                locks::HELPERS
            )
            .map_err(|e| e.to_string())?;
        }
    }
    if count == 0 {
        return Ok(ExitCode::SUCCESS);
    }
    writeln!(out, "\n{count} problem(s).\n\n{LOCK_GUIDANCE}").map_err(|e| e.to_string())?;
    Ok(ExitCode::FAILURE)
}

fn check_layers() -> Result<ExitCode, String> {
    let root = repo_root()?;
    let table = fs::read_to_string(root.join(layers::TABLE))
        .map_err(|error| format!("{}: {error}", layers::TABLE))?;
    let tracked = rust_files(&root, &[PRODUCTION_CODE])?;
    let read = |file: &str| fs::read_to_string(root.join(file)).ok();
    let problems = layers::check(&read, &tracked, &table)?;
    if problems.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    let mut out = io::stdout().lock();
    for problem in &problems {
        writeln!(out, "{problem}").map_err(|e| e.to_string())?;
    }
    writeln!(out, "\n{} problem(s).\n\n{LAYER_GUIDANCE}", problems.len())
        .map_err(|e| e.to_string())?;
    Ok(ExitCode::FAILURE)
}

fn list_file(root: &Path, name: &str) -> Result<Vec<String>, String> {
    let text = fs::read_to_string(root.join(name)).map_err(|error| format!("{name}: {error}"))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

fn check_json_values() -> Result<ExitCode, String> {
    let root = repo_root()?;
    let paths = list_file(&root, JSON_PATHS)?;
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    let owners = list_file(&root, JSON_OWNERS)?;
    let owners: Vec<&str> = owners.iter().map(String::as_str).collect();
    let mut scans = Vec::new();
    for file in rust_files(&root, &paths)? {
        let scan = json_values::scan(&read(&root, &file)?);
        scans.push((file, scan));
    }
    let test_paths: Vec<String> = scans
        .iter()
        .flat_map(|(file, scan)| spawns::test_paths(file, &scan.test_modules))
        .collect();
    let test_paths: Vec<&str> = test_paths.iter().map(String::as_str).collect();
    let mut out = io::stdout().lock();
    let mut count = 0;
    for path in &paths {
        if !scans.iter().any(|(file, _)| spawns::listed(file, &[path])) {
            count += 1;
            writeln!(out, "{JSON_PATHS}: {path} names no Rust file").map_err(|e| e.to_string())?;
        }
    }
    for owner in &owners {
        if !scans.iter().any(|(file, _)| file == owner) {
            count += 1;
            writeln!(
                out,
                "{JSON_OWNERS}: {owner} names no Rust file under the paths in {JSON_PATHS}"
            )
            .map_err(|e| e.to_string())?;
        }
    }
    for (file, scan) in &scans {
        if owners.contains(&file.as_str()) || spawns::listed(file, &test_paths) {
            continue;
        }
        for finding in &scan.findings {
            count += 1;
            writeln!(
                out,
                "{file}:{}: {} is untyped JSON; derive Serialize/Deserialize on a type, or use \
                 CustomClaims (src/core/claims.rs) or AuditMetadata (src/audit/context.rs)",
                finding.line, finding.form
            )
            .map_err(|e| e.to_string())?;
        }
    }
    if count == 0 {
        return Ok(ExitCode::SUCCESS);
    }
    writeln!(out, "\n{count} problem(s).\n\n{JSON_GUIDANCE}").map_err(|e| e.to_string())?;
    Ok(ExitCode::FAILURE)
}

fn check_sizes() -> Result<ExitCode, String> {
    let root = repo_root()?;
    let baseline = fs::read_to_string(root.join(sizes::BASELINE))
        .map_err(|error| format!("{}: {error}", sizes::BASELINE))?;
    let mut files = Vec::new();
    for file in rust_files(&root, &[PRODUCTION_CODE])? {
        let lines = read(&root, &file)?.lines().count();
        files.push((file, lines));
    }
    let problems = sizes::check(&files, &baseline);
    if problems.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    let mut out = io::stdout().lock();
    for problem in &problems {
        writeln!(out, "{problem}").map_err(|e| e.to_string())?;
    }
    writeln!(out, "\n{} problem(s).\n\n{SIZE_GUIDANCE}", problems.len())
        .map_err(|e| e.to_string())?;
    Ok(ExitCode::FAILURE)
}

fn check_errors() -> Result<ExitCode, String> {
    let root = repo_root()?;
    let mut out = io::stdout().lock();
    let mut count = 0;
    for file in rust_files(&root, &[PRODUCTION_CODE])? {
        let findings =
            errors::find(&read(&root, &file)?).map_err(|error| format!("{file}:{error}"))?;
        for finding in findings {
            count += 1;
            writeln!(
                out,
                "{file}:{}: pub enum {} has no #[non_exhaustive]",
                finding.line, finding.name
            )
            .map_err(|e| e.to_string())?;
        }
    }
    if count == 0 {
        return Ok(ExitCode::SUCCESS);
    }
    writeln!(out, "\n{count} problem(s).\n\n{ERROR_GUIDANCE}").map_err(|e| e.to_string())?;
    Ok(ExitCode::FAILURE)
}

fn find_mod_files(root: &Path) -> Result<Vec<(String, Vec<mod_files::Finding>)>, String> {
    let mut files = Vec::new();
    for file in rust_files(root, &[PRODUCTION_CODE])? {
        if Path::new(&file)
            .file_name()
            .is_some_and(|name| name == "mod.rs")
        {
            let found =
                mod_files::find(&read(root, &file)?).map_err(|error| format!("{file}:{error}"))?;
            files.push((file, found));
        }
    }
    Ok(files)
}

fn check_mod_files() -> Result<ExitCode, String> {
    let root = repo_root()?;
    let baseline = fs::read_to_string(root.join(mod_files::BASELINE))
        .map_err(|error| format!("{}: {error}", mod_files::BASELINE))?;
    let problems = mod_files::check(&find_mod_files(&root)?, &baseline);
    if problems.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    let mut out = io::stdout().lock();
    for problem in &problems {
        writeln!(out, "{problem}").map_err(|e| e.to_string())?;
    }
    writeln!(out, "\n{} problem(s).\n\n{MOD_RS_GUIDANCE}", problems.len())
        .map_err(|e| e.to_string())?;
    Ok(ExitCode::FAILURE)
}

fn print_mod_files_baseline() -> Result<ExitCode, String> {
    let root = repo_root()?;
    let mut out = io::stdout().lock();
    for (file, findings) in find_mod_files(&root)? {
        if !findings.is_empty() {
            writeln!(out, "{file} {}", findings.len()).map_err(|e| e.to_string())?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn find_allows(root: &Path) -> Result<Vec<(String, Vec<allows::Allow>)>, String> {
    let mut files = Vec::new();
    for file in rust_files(root, &[])? {
        let found = allows::find(&read(root, &file)?).map_err(|error| format!("{file}:{error}"))?;
        files.push((file, found));
    }
    Ok(files)
}

fn check_allows() -> Result<ExitCode, String> {
    let root = repo_root()?;
    let baseline = fs::read_to_string(root.join(allows::BASELINE))
        .map_err(|error| format!("{}: {error}", allows::BASELINE))?;
    let problems = allows::check(&find_allows(&root)?, &baseline);
    if problems.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    let mut out = io::stdout().lock();
    for problem in &problems {
        writeln!(out, "{problem}").map_err(|e| e.to_string())?;
    }
    writeln!(out, "\n{} problem(s).\n\n{ALLOW_GUIDANCE}", problems.len())
        .map_err(|e| e.to_string())?;
    Ok(ExitCode::FAILURE)
}

fn print_allows_baseline() -> Result<ExitCode, String> {
    let root = repo_root()?;
    let mut out = io::stdout().lock();
    write!(out, "{}", allows::baseline(&find_allows(&root)?)).map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

fn strip_comments(paths: &[&str]) -> Result<ExitCode, String> {
    let root = repo_root()?;
    let mut changed = 0;
    for file in rust_files(&root, paths)? {
        let source = read(&root, &file)?;
        let stripped = comments::strip(&source);
        if stripped != source {
            fs::write(root.join(&file), stripped).map_err(|error| format!("{file}: {error}"))?;
            changed += 1;
        }
    }
    writeln!(
        io::stdout(),
        "{changed} file(s) changed. Run cargo fmt next."
    )
    .map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

struct WorkingTree(PathBuf);

impl weaker::Tree for WorkingTree {
    fn read(&self, file: &str) -> Result<String, String> {
        match fs::read_to_string(self.0.join(file)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            result => result.map_err(|error| format!("{file}: {error}")),
        }
    }

    fn lint_attributes(&self) -> Result<Vec<String>, String> {
        grep_lint_attributes(&self.0, &[])
    }
}

struct Commit {
    root: PathBuf,
    id: String,
}

impl weaker::Tree for Commit {
    fn read(&self, file: &str) -> Result<String, String> {
        let listed = git(
            &self.root,
            &["ls-tree", "--name-only", &self.id, "--", file],
        )?;
        if listed.is_empty() {
            return Ok(String::new());
        }
        git(&self.root, &["show", &format!("{}:{file}", self.id)])
    }

    fn lint_attributes(&self) -> Result<Vec<String>, String> {
        grep_lint_attributes(&self.root, &[&self.id])
    }
}

fn grep_lint_attributes(root: &Path, commit: &[&str]) -> Result<Vec<String>, String> {
    let pattern = r"^\s*#!?\[(deny|forbid)\(";
    let mut args = vec!["grep", "-h", "-E", pattern];
    args.extend_from_slice(commit);
    args.extend_from_slice(&["--", "src/*.rs"]);
    Ok(git(root, &args)?.lines().map(str::to_owned).collect())
}

fn check_weaker(base: &str) -> Result<ExitCode, String> {
    let root = repo_root()?;
    let id = git(&root, &["merge-base", base, "HEAD"])?.trim().to_owned();
    let commit = Commit {
        root: root.clone(),
        id,
    };
    let problems = weaker::check(&commit, &WorkingTree(root))?;
    if problems.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    let mut out = io::stdout().lock();
    writeln!(out, "{}\n\n{WEAKER_GUIDANCE}", problems.join("\n")).map_err(|e| e.to_string())?;
    Ok(ExitCode::FAILURE)
}

fn repo_root() -> Result<PathBuf, String> {
    let output = git(Path::new("."), &["rev-parse", "--show-toplevel"])?;
    Ok(PathBuf::from(output.trim()))
}

fn rust_files(root: &Path, paths: &[&str]) -> Result<Vec<String>, String> {
    let mut args = vec!["ls-files", "-z", "--"];
    args.extend_from_slice(paths);
    let output = git(root, &args)?;
    Ok(output
        .split('\0')
        .filter(|file| {
            Path::new(file)
                .extension()
                .is_some_and(|extension| extension == "rs")
        })
        .map(str::to_owned)
        .collect())
}

fn read(root: &Path, file: &str) -> Result<String, String> {
    fs::read_to_string(root.join(file)).map_err(|error| format!("{file}: {error}"))
}

fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .map_err(|error| format!("git: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|error| format!("git output: {error}"))
}
