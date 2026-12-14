use crate::spawns::{self, Scan};

pub const CHECKED: &str = "src/protocol";

pub const ENGINE_TRAITS: &str = "src/identity/api";

const BANNED: [&str; 3] = ["spawn_blocking", "IdentityEngine", "identity::prelude"];

pub fn banned(api_sources: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = BANNED.iter().map(|name| (*name).to_owned()).collect();
    for line in api_sources.iter().flat_map(|source| source.lines()) {
        let Some(rest) = line.trim_start().strip_prefix("pub trait ") else {
            continue;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

pub fn scan(source: &str, banned: &[String]) -> Scan {
    let names: Vec<&str> = banned.iter().map(String::as_str).collect();
    spawns::scan_names(source, &names)
}

pub fn checked(path: &str) -> bool {
    spawns::listed(path, &[CHECKED])
}

#[cfg(test)]
mod tests {
    use super::{banned, checked, scan};

    const API: &str = "pub trait RealmEngine: Send + Sync {}\n\n\
                       pub trait UserEngine: Send + Sync {\n    fn get_user(&self);\n}\n";

    fn lines(source: &str) -> Vec<usize> {
        scan(source, &banned(&[API]))
            .findings
            .iter()
            .map(|f| f.line)
            .collect()
    }

    fn forms(source: &str) -> Vec<String> {
        scan(source, &banned(&[API]))
            .findings
            .into_iter()
            .map(|f| f.form)
            .collect()
    }

    const NONE: Vec<usize> = Vec::new();

    #[test]
    fn flags_every_form_of_spawn_blocking() {
        let source = "fn a() {\n\
                      tokio::task::spawn_blocking(move || b());\n\
                      task::spawn_blocking(b);\n\
                      handle.spawn_blocking(job);\n\
                      ::tokio::task::spawn_blocking(b);\n\
                      let f = futs.map(tokio::task::spawn_blocking);\n\
                      }\n";
        assert_eq!(lines(source), vec![2, 3, 4, 5, 6]);
        assert_eq!(
            forms(source),
            vec![
                "tokio::task::spawn_blocking",
                "task::spawn_blocking",
                ".spawn_blocking",
                "::tokio::task::spawn_blocking",
                "tokio::task::spawn_blocking",
            ]
        );
    }

    #[test]
    fn flags_a_use_that_imports_spawn_blocking() {
        let source = "use tokio::task::spawn_blocking;\n\
                      use tokio::task::{self, spawn_blocking as off};\n";
        assert_eq!(lines(source), vec![1, 2]);
    }

    #[test]
    fn flags_every_reference_to_the_identity_engine_trait() {
        let source = "use crate::identity::{IdentityEngine, IdentityError};\n\
                      pub struct S {\n    pub identity: Arc<dyn IdentityEngine>,\n}\n\
                      fn a(identity: &dyn crate::identity::IdentityEngine) {}\n\
                      fn b<E: IdentityEngine>(e: &E) {}\n";
        assert_eq!(lines(source), vec![1, 3, 5, 6]);
        assert_eq!(
            forms(source),
            vec![
                "IdentityEngine",
                "IdentityEngine",
                "crate::identity::IdentityEngine",
                "IdentityEngine",
            ]
        );
    }

    #[test]
    fn flags_every_engine_trait_that_the_api_files_declare() {
        let source = "use crate::identity::{RealmEngine, User};\n\
                      fn a(e: &dyn UserEngine) {}\n\
                      fn b(e: &dyn crate::identity::api::RealmEngine) {}\n";
        assert_eq!(lines(source), vec![1, 2, 3]);
        assert_eq!(
            forms(source),
            vec![
                "RealmEngine",
                "UserEngine",
                "crate::identity::api::RealmEngine"
            ]
        );
    }

    #[test]
    fn lists_the_fixed_names_and_each_declared_trait_once() {
        assert_eq!(
            banned(&[API, "pub trait RealmEngine {}\n"]),
            vec![
                "spawn_blocking",
                "IdentityEngine",
                "identity::prelude",
                "RealmEngine",
                "UserEngine",
            ]
        );
    }

    #[test]
    fn flags_an_import_of_the_identity_prelude() {
        let source = "use crate::identity::prelude::*;\n\
                      use hearth::identity::{prelude::*, User};\n\
                      use crate::identity::{self, keys::{a, b}, prelude};\n";
        assert_eq!(lines(source), vec![1, 2, 3]);
        assert_eq!(
            forms(source),
            vec![
                "crate::identity::prelude",
                "identity::prelude",
                "identity::prelude",
            ]
        );
    }

    #[test]
    fn allows_a_prelude_of_another_module() {
        let source = "use std::io::prelude::*;\n\
                      use crate::identity::keys::{prelude, b};\n\
                      fn a() { let prelude = 1; f(x, prelude); }\n\
                      struct S { prelude: u8 }\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn allows_names_that_only_contain_a_banned_name() {
        let source = "fn a() {\n\
                      let x = my_spawn_blocking_helper();\n\
                      let y = IdentityEngineConfig::default();\n\
                      let z = UserEngineConfig::default();\n\
                      std::thread::spawn(move || b());\n\
                      tokio::task::block_in_place(|| b());\n\
                      }\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn allows_a_banned_name_inside_a_string_or_a_comment() {
        let source = "let a = \"tokio::task::spawn_blocking\";\n\
                      // Arc<dyn IdentityEngine>\n\
                      /* spawn_blocking */\n\
                      fn c() {}\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn allows_a_banned_name_in_test_code() {
        let source = "fn a() {}\n\
                      #[cfg(test)]\nmod tests {\n    use crate::identity::IdentityEngine;\n\
                      #[test]\n    fn t() {\n        tokio::task::spawn_blocking(|| ());\n    }\n}\n\
                      #[cfg(test)]\nfn helper(e: &dyn IdentityEngine) {}\n";
        assert_eq!(lines(source), NONE);
        assert_eq!(
            lines("#![cfg(test)]\nfn a() { tokio::task::spawn_blocking(|| ()); }\n"),
            NONE
        );
    }

    #[test]
    fn checks_the_code_after_a_test_item_and_behind_a_wider_cfg() {
        let source = "#[cfg(test)]\nmod tests {\n    fn t() { spawn_blocking(|| ()); }\n}\n\
                      fn a() { tokio::task::spawn_blocking(|| ()); }\n\
                      #[cfg(any(test, feature = \"test-hooks\"))]\n\
                      fn b(e: &dyn IdentityEngine) {}\n";
        assert_eq!(lines(source), vec![5, 7]);
    }

    #[test]
    fn reports_out_of_line_test_modules() {
        let modules = scan("#[cfg(test)]\nmod tests;\n", &banned(&[])).test_modules;
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0].name, "tests");
    }

    #[test]
    fn checks_only_protocol_code() {
        assert!(checked("src/protocol/http/admin.rs"));
        assert!(checked("src/protocol/web/mod.rs"));
        assert!(!checked("src/protocol.rs"));
        assert!(!checked("src/protocolx/a.rs"));
        assert!(!checked("src/identity/facade.rs"));
        assert!(!checked("src/cluster/engine.rs"));
        assert!(!checked("src/main.rs"));
    }
}
