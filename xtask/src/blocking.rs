use crate::spawns::{self, Scan};

pub const CHECKED: &str = "src/protocol";

const BANNED: [&str; 2] = ["spawn_blocking", "IdentityEngine"];

pub fn scan(source: &str) -> Scan {
    spawns::scan_names(source, &BANNED)
}

pub fn checked(path: &str) -> bool {
    spawns::listed(path, &[CHECKED])
}

#[cfg(test)]
mod tests {
    use super::{checked, scan};

    fn lines(source: &str) -> Vec<usize> {
        scan(source).findings.iter().map(|f| f.line).collect()
    }

    fn forms(source: &str) -> Vec<String> {
        scan(source).findings.into_iter().map(|f| f.form).collect()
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
    fn allows_names_that_only_contain_a_banned_name() {
        let source = "fn a() {\n\
                      let x = my_spawn_blocking_helper();\n\
                      let y = IdentityEngineConfig::default();\n\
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
        let modules = scan("#[cfg(test)]\nmod tests;\n").test_modules;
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
