use std::ops::Range;

use ra_ap_rustc_lexer::TokenKind;

use crate::comments::tokens;

pub struct Finding {
    pub line: usize,
    pub form: String,
}

pub struct TestModule {
    pub parents: Vec<String>,
    pub name: String,
    pub path: Option<String>,
}

pub struct Scan {
    pub findings: Vec<Finding>,
    pub test_modules: Vec<TestModule>,
}

const SPAWNS: [&str; 2] = ["spawn", "spawn_local"];
const TASK_SETS: [&str; 2] = ["JoinSet", "LocalSet"];
const SPAWN_OWNERS: [&str; 6] = ["tokio", "task", "Handle", "Runtime", "JoinSet", "LocalSet"];

struct Token<'a> {
    kind: TokenKind,
    text: &'a str,
    start: usize,
}

impl Token<'_> {
    fn is(&self, kind: TokenKind) -> bool {
        self.kind == kind
    }

    fn ident(&self, name: &str) -> bool {
        self.kind == TokenKind::Ident && self.text == name
    }

    fn ident_in(&self, names: &[&str]) -> bool {
        self.kind == TokenKind::Ident && names.contains(&self.text)
    }
}

struct Code<'a> {
    source: &'a str,
    tokens: Vec<Token<'a>>,
}

pub fn scan(source: &str) -> Scan {
    let code = Code::new(source);
    let (whole_file, tests) = code.test_items();
    let test_modules = code.test_modules(whole_file, &tests);
    let findings = if whole_file {
        Vec::new()
    } else {
        code.findings(&tests)
    };
    Scan {
        findings,
        test_modules,
    }
}

pub fn scan_names(source: &str, names: &[&str]) -> Scan {
    let code = Code::new(source);
    let (whole_file, tests) = code.test_items();
    let test_modules = code.test_modules(whole_file, &tests);
    let findings = if whole_file {
        Vec::new()
    } else {
        code.names(&tests, names)
    };
    Scan {
        findings,
        test_modules,
    }
}

pub fn scan_with(
    source: &str,
    find: impl Fn(&[(TokenKind, &str)], usize) -> Option<(String, usize)>,
) -> Scan {
    let code = Code::new(source);
    let (whole_file, tests) = code.test_items();
    let test_modules = code.test_modules(whole_file, &tests);
    let findings = if whole_file {
        Vec::new()
    } else {
        code.found_by(&tests, find)
    };
    Scan {
        findings,
        test_modules,
    }
}

pub fn listed(path: &str, entries: &[&str]) -> bool {
    entries.iter().any(|entry| {
        let entry = entry.trim_end_matches('/');
        path == entry
            || path
                .strip_prefix(entry)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

pub fn test_paths(file: &str, modules: &[TestModule]) -> Vec<String> {
    let (parent, name) = file.rsplit_once('/').unwrap_or(("", file));
    let module_dir = match name {
        "mod.rs" | "lib.rs" | "main.rs" => parent.to_owned(),
        _ => format!("{parent}/{}", name.trim_end_matches(".rs")),
    };
    let mut paths = Vec::new();
    for module in modules {
        let nested = std::iter::once(module_dir.as_str())
            .chain(module.parents.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join("/");
        let target = match &module.path {
            None => format!("{nested}/{}.rs", module.name),
            Some(path) if module.parents.is_empty() => format!("{parent}/{path}"),
            Some(path) => format!("{nested}/{path}"),
        };
        let folder = format!("{}/", target.trim_end_matches(".rs"));
        paths.push(target);
        paths.push(folder);
    }
    paths
}

impl<'a> Code<'a> {
    fn new(source: &'a str) -> Self {
        let tokens = tokens(source)
            .filter(|(kind, _)| {
                !matches!(
                    kind,
                    TokenKind::Whitespace
                        | TokenKind::LineComment { .. }
                        | TokenKind::BlockComment { .. }
                )
            })
            .map(|(kind, span)| Token {
                kind,
                text: &source[span.clone()],
                start: span.start,
            })
            .collect();
        Self { source, tokens }
    }

    fn at(&self, index: usize) -> Option<&Token<'a>> {
        self.tokens.get(index)
    }

    fn line(&self, index: usize) -> usize {
        self.source[..self.tokens[index].start]
            .matches('\n')
            .count()
            + 1
    }

    fn cfg_test_attribute(&self, index: usize) -> Option<(bool, usize)> {
        let inner = self.at(index + 1).is_some_and(|t| t.is(TokenKind::Bang));
        let open = index + 1 + usize::from(inner);
        let kinds = [
            (TokenKind::Pound, ""),
            (TokenKind::OpenBracket, ""),
            (TokenKind::Ident, "cfg"),
            (TokenKind::OpenParen, ""),
            (TokenKind::Ident, "test"),
            (TokenKind::CloseParen, ""),
            (TokenKind::CloseBracket, ""),
        ];
        let matched = kinds.iter().enumerate().all(|(offset, (kind, text))| {
            let at = if offset == 0 {
                index
            } else {
                open + offset - 1
            };
            self.at(at)
                .is_some_and(|t| t.kind == *kind && (text.is_empty() || t.text == *text))
        });
        matched.then_some((inner, open + 6))
    }

    fn test_items(&self) -> (bool, Vec<Range<usize>>) {
        let mut items = Vec::new();
        let mut index = 0;
        while index < self.tokens.len() {
            match self.cfg_test_attribute(index) {
                Some((true, _)) => return (true, items),
                Some((false, after)) => {
                    let end = self.item_end(after);
                    items.push(index..end);
                    index = end;
                }
                None => index += 1,
            }
        }
        (false, items)
    }

    fn item_end(&self, mut index: usize) -> usize {
        while self.at(index).is_some_and(|t| t.is(TokenKind::Pound))
            && self
                .at(index + 1)
                .is_some_and(|t| t.is(TokenKind::OpenBracket))
        {
            index = self.matching(index + 1) + 1;
        }
        let mut depth = 0usize;
        while let Some(token) = self.at(index) {
            match token.kind {
                TokenKind::OpenBrace if depth == 0 => return self.matching(index) + 1,
                TokenKind::Semi | TokenKind::Comma if depth == 0 => return index + 1,
                TokenKind::CloseParen | TokenKind::CloseBracket | TokenKind::CloseBrace
                    if depth == 0 =>
                {
                    return index
                }
                TokenKind::OpenParen | TokenKind::OpenBracket | TokenKind::OpenBrace => depth += 1,
                TokenKind::CloseParen | TokenKind::CloseBracket | TokenKind::CloseBrace => {
                    depth -= 1;
                }
                _ => {}
            }
            index += 1;
        }
        index
    }

    fn matching(&self, open: usize) -> usize {
        let mut depth = 0usize;
        for (index, token) in self.tokens.iter().enumerate().skip(open) {
            match token.kind {
                TokenKind::OpenParen | TokenKind::OpenBracket | TokenKind::OpenBrace => depth += 1,
                TokenKind::CloseParen | TokenKind::CloseBracket | TokenKind::CloseBrace => {
                    depth -= 1;
                    if depth == 0 {
                        return index;
                    }
                }
                _ => {}
            }
        }
        self.tokens.len()
    }

    fn test_modules(&self, whole_file: bool, tests: &[Range<usize>]) -> Vec<TestModule> {
        let mut modules = Vec::new();
        let mut inline: Vec<(String, usize)> = Vec::new();
        let mut depth = 0usize;
        let mut path: Option<String> = None;
        for (index, token) in self.tokens.iter().enumerate() {
            match token.kind {
                TokenKind::OpenBrace => {
                    depth += 1;
                    if let (Some(keyword), Some(name)) = (
                        index.checked_sub(2).and_then(|i| self.at(i)),
                        index.checked_sub(1).and_then(|i| self.at(i)),
                    ) {
                        if keyword.ident("mod") && name.is(TokenKind::Ident) {
                            inline.push((name.text.to_owned(), depth));
                        }
                    }
                    path = None;
                }
                TokenKind::CloseBrace => {
                    if inline.last().is_some_and(|(_, open)| *open == depth) {
                        inline.pop();
                    }
                    depth = depth.saturating_sub(1);
                    path = None;
                }
                TokenKind::Ident
                    if token.text == "path"
                        && self.at(index + 1).is_some_and(|t| t.is(TokenKind::Eq))
                        && index
                            .checked_sub(1)
                            .and_then(|i| self.at(i))
                            .is_some_and(|t| t.is(TokenKind::OpenBracket)) =>
                {
                    path = self
                        .at(index + 2)
                        .map(|t| t.text.trim_matches('"').to_owned());
                }
                TokenKind::Ident
                    if token.text == "mod"
                        && self.at(index + 1).is_some_and(|t| t.is(TokenKind::Ident))
                        && self.at(index + 2).is_some_and(|t| t.is(TokenKind::Semi)) =>
                {
                    if whole_file || tests.iter().any(|item| item.contains(&index)) {
                        modules.push(TestModule {
                            parents: inline.iter().map(|(name, _)| name.clone()).collect(),
                            name: self.tokens[index + 1].text.to_owned(),
                            path: path.take(),
                        });
                    }
                    path = None;
                }
                TokenKind::Semi => path = None,
                _ => {}
            }
        }
        modules
    }

    fn findings(&self, tests: &[Range<usize>]) -> Vec<Finding> {
        let mut findings: Vec<Finding> = Vec::new();
        let mut index = 0;
        while index < self.tokens.len() {
            if let Some(item) = tests.iter().find(|item| item.contains(&index)) {
                index = item.end;
                continue;
            }
            let token = &self.tokens[index];
            let (form, next) = if token.ident("use") {
                let end = (index..self.tokens.len())
                    .find(|&i| self.tokens[i].is(TokenKind::Semi))
                    .unwrap_or(self.tokens.len());
                (self.spawning_use(index, end), end)
            } else {
                (self.spawn_at(index), index + 1)
            };
            if let Some(form) = form {
                let line = self.line(index);
                if findings.last().is_none_or(|last| last.line != line) {
                    findings.push(Finding { line, form });
                }
            }
            index = next;
        }
        findings
    }

    fn found_by(
        &self,
        tests: &[Range<usize>],
        find: impl Fn(&[(TokenKind, &str)], usize) -> Option<(String, usize)>,
    ) -> Vec<Finding> {
        let tokens: Vec<(TokenKind, &str)> = self.tokens.iter().map(|t| (t.kind, t.text)).collect();
        let mut findings: Vec<Finding> = Vec::new();
        let mut index = 0;
        while index < tokens.len() {
            if let Some(item) = tests.iter().find(|item| item.contains(&index)) {
                index = item.end;
                continue;
            }
            match find(&tokens, index) {
                Some((form, next)) => {
                    let line = self.line(index);
                    if findings.last().is_none_or(|last| last.line != line) {
                        findings.push(Finding { line, form });
                    }
                    index = next.max(index + 1);
                }
                None => index += 1,
            }
        }
        findings
    }

    fn names(&self, tests: &[Range<usize>], names: &[&str]) -> Vec<Finding> {
        let mut findings: Vec<Finding> = Vec::new();
        let mut index = 0;
        while index < self.tokens.len() {
            if let Some(item) = tests.iter().find(|item| item.contains(&index)) {
                index = item.end;
                continue;
            }
            if let Some(form) = self.named(index, names) {
                let line = self.line(index);
                if findings.last().is_none_or(|last| last.line != line) {
                    findings.push(Finding { line, form });
                }
            }
            index += 1;
        }
        findings
    }

    fn named(&self, index: usize, names: &[&str]) -> Option<String> {
        let token = &self.tokens[index];
        if !token.is(TokenKind::Ident) {
            return None;
        }
        names.iter().find_map(|name| match name.rsplit_once("::") {
            None => (token.text == *name).then(|| self.path_to(index)),
            Some((parent, last)) if token.text == last => {
                if self.after_colons(index) {
                    (index >= 3 && self.tokens[index - 3].ident(parent))
                        .then(|| self.path_to(index))
                } else {
                    self.in_use_tree_of(index, parent)
                        .then(|| (*name).to_owned())
                }
            }
            Some(_) => None,
        })
    }

    fn after_colons(&self, index: usize) -> bool {
        index >= 2
            && self.tokens[index - 1].is(TokenKind::Colon)
            && self.tokens[index - 2].is(TokenKind::Colon)
    }

    fn in_use_tree_of(&self, index: usize, parent: &str) -> bool {
        if index == 0
            || !matches!(
                self.tokens[index - 1].kind,
                TokenKind::OpenBrace | TokenKind::Comma
            )
        {
            return false;
        }
        let mut depth = 0usize;
        let mut at = index;
        while at > 0 {
            at -= 1;
            match self.tokens[at].kind {
                TokenKind::CloseBrace => depth += 1,
                TokenKind::OpenBrace if depth > 0 => depth -= 1,
                TokenKind::OpenBrace => {
                    return self.after_colons(at) && at >= 3 && self.tokens[at - 3].ident(parent)
                }
                TokenKind::Semi => return false,
                _ => {}
            }
        }
        false
    }

    fn path_to(&self, index: usize) -> String {
        let colons = |i: usize| {
            i >= 2
                && self.tokens[i - 1].is(TokenKind::Colon)
                && self.tokens[i - 2].is(TokenKind::Colon)
        };
        let mut start = index;
        while colons(start) {
            if start >= 3 && self.tokens[start - 3].is(TokenKind::Ident) {
                start -= 3;
            } else {
                start -= 2;
                break;
            }
        }
        if start == index && index > 0 && self.tokens[index - 1].is(TokenKind::Dot) {
            start -= 1;
        }
        self.tokens[start..=index].iter().map(|t| t.text).collect()
    }

    fn spawning_use(&self, start: usize, end: usize) -> Option<String> {
        let tree = &self.tokens[start + 1..end];
        let root = tree.iter().find(|t| t.is(TokenKind::Ident))?;
        let spawns = tree.iter().enumerate().any(|(i, t)| {
            t.ident_in(&SPAWNS)
                || t.ident_in(&TASK_SETS)
                || (t.is(TokenKind::Star)
                    && i >= 3
                    && tree[i - 1].is(TokenKind::Colon)
                    && tree[i - 2].is(TokenKind::Colon)
                    && tree[i - 3].ident_in(&["tokio", "task"]))
        });
        (root.text == "tokio" && spawns).then(|| {
            let text = &self.source[self.tokens[start].start
                ..self.at(end).map_or(self.source.len(), |semi| semi.start)];
            text.split_whitespace().collect::<Vec<_>>().join(" ")
        })
    }

    fn spawn_at(&self, index: usize) -> Option<String> {
        let token = &self.tokens[index];
        if token.ident_in(&TASK_SETS) {
            return Some(token.text.to_owned());
        }
        if !token.ident_in(&SPAWNS) || index == 0 {
            return None;
        }
        let colons = |i: usize| {
            i >= 2
                && self.tokens[i - 1].is(TokenKind::Colon)
                && self.tokens[i - 2].is(TokenKind::Colon)
        };
        if colons(index) && index >= 3 && self.tokens[index - 3].ident_in(&SPAWN_OWNERS) {
            let mut start = index - 3;
            while colons(start) {
                if start >= 3 && self.tokens[start - 3].is(TokenKind::Ident) {
                    start -= 3;
                } else {
                    start -= 2;
                    break;
                }
            }
            return Some(self.tokens[start..=index].iter().map(|t| t.text).collect());
        }
        let argument = self.at(index + 2)?;
        let future = self.tokens[index - 1].is(TokenKind::Dot)
            && self.at(index + 1)?.is(TokenKind::OpenParen)
            && !matches!(
                argument.kind,
                TokenKind::CloseParen | TokenKind::Or | TokenKind::OpenBrace
            )
            && !argument.ident("move");
        future.then(|| format!(".{}({}", token.text, argument.text))
    }
}

#[cfg(test)]
mod tests {
    use super::{listed, scan, test_paths};

    fn lines(source: &str) -> Vec<usize> {
        scan(source).findings.iter().map(|f| f.line).collect()
    }

    fn forms(source: &str) -> Vec<String> {
        scan(source).findings.into_iter().map(|f| f.form).collect()
    }

    const NONE: Vec<usize> = Vec::new();

    const OWNERS: &[&str] = &["src/main.rs", "src/cluster", "src/webhook/dispatcher.rs"];

    #[test]
    fn flags_tokio_spawn() {
        assert_eq!(lines("fn a() {\n    tokio::spawn(async {});\n}\n"), vec![2]);
        assert_eq!(forms("fn a() { tokio::spawn(f()); }"), vec!["tokio::spawn"]);
    }

    #[test]
    fn a_file_no_owner_lists_is_checked() {
        assert!(!listed("src/identity/engine/mod.rs", OWNERS));
        assert!(!listed("src/webhook/ssrf.rs", OWNERS));
        assert!(!listed("src/cluster_cli.rs", OWNERS));
        assert!(!listed("src/main.rs.bak", OWNERS));
    }

    #[test]
    fn an_owner_file_or_a_file_under_an_owner_folder_is_not_checked() {
        assert!(listed("src/main.rs", OWNERS));
        assert!(listed("src/webhook/dispatcher.rs", OWNERS));
        assert!(listed("src/cluster/engine.rs", OWNERS));
        assert!(listed("src/cluster/raft/network.rs", &["src/cluster/"]));
    }

    #[test]
    fn flags_every_path_form_of_a_task_spawn() {
        let source = "fn a() {\n\
                      tokio::task::spawn(f());\n\
                      task::spawn(f());\n\
                      tokio::task::spawn_local(f());\n\
                      tokio::runtime::Handle::spawn(&h, f());\n\
                      Runtime::spawn(&rt, f());\n\
                      ::tokio::spawn(f());\n\
                      }\n";
        assert_eq!(lines(source), vec![2, 3, 4, 5, 6, 7]);
        assert_eq!(
            forms(source),
            vec![
                "tokio::task::spawn",
                "task::spawn",
                "tokio::task::spawn_local",
                "tokio::runtime::Handle::spawn",
                "Runtime::spawn",
                "::tokio::spawn",
            ]
        );
    }

    #[test]
    fn flags_a_spawn_passed_as_a_function_value() {
        assert_eq!(lines("let h = futs.map(tokio::spawn);\n"), vec![1]);
    }

    #[test]
    fn flags_a_use_that_imports_spawn_from_tokio() {
        let source = "use tokio::spawn;\n\
                      use tokio::task::{self, spawn_local};\n\
                      use tokio::task::spawn as go;\n\
                      use ::tokio::{\n    sync::Mutex,\n    spawn,\n};\n\
                      use tokio::*;\n\
                      use tokio::task::*;\n";
        assert_eq!(lines(source), vec![1, 2, 3, 4, 8, 9]);
        assert_eq!(forms("use tokio::spawn;\n"), vec!["use tokio::spawn"]);
    }

    #[test]
    fn allows_a_use_of_tokio_that_imports_no_spawn() {
        let source = "use tokio::sync::Mutex;\nuse tokio::task::spawn_blocking;\n\
                      use tokio::runtime::*;\nuse std::thread::spawn;\nuse my::spawn;\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn flags_a_method_spawn_that_is_handed_a_future() {
        let source = "fn a(h: Handle, set: &mut JoinSet<()>) {\n\
                      h.spawn(async move { b().await });\n\
                      Handle::current().spawn(fut);\n\
                      local.spawn_local(run(x));\n\
                      }\n";
        assert_eq!(lines(source), vec![1, 2, 3, 4]);
        assert_eq!(
            forms(source),
            vec!["JoinSet", ".spawn(async", ".spawn(fut", ".spawn_local(run"]
        );
    }

    #[test]
    fn flags_a_joinset_or_localset() {
        assert_eq!(
            lines("let mut set = tokio::task::JoinSet::new();\nlet l = LocalSet::new();\n"),
            vec![1, 2]
        );
    }

    #[test]
    fn allows_spawn_blocking() {
        let source = "fn a() {\n\
                      tokio::task::spawn_blocking(move || b());\n\
                      task::spawn_blocking(b);\n\
                      handle.spawn_blocking(job);\n\
                      }\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn allows_os_threads_and_processes() {
        let source = "fn a() {\n\
                      std::thread::spawn(move || b());\n\
                      thread::spawn(|| b());\n\
                      std::thread::Builder::new().name(n).spawn(move || b());\n\
                      std::thread::Builder::new().spawn({\n    let s = 1;\n    move || s\n});\n\
                      std::thread::scope(|s| { s.spawn(|| b()); });\n\
                      Command::new(\"x\").spawn();\n\
                      spawn(&mut state, op);\n\
                      }\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn allows_a_spawn_inside_a_string_or_a_comment() {
        let source = "let a = \"tokio::spawn(async {})\";\n\
                      let b = r#\"use tokio::spawn;\"#;\n\
                      // tokio::spawn(async {});\n\
                      /* h.spawn(async {}) */\n\
                      /// tokio::task::JoinSet\n\
                      fn c() {}\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn allows_a_spawn_inside_a_cfg_test_module() {
        let source = "fn a() {}\n\
                      #[cfg(test)]\nmod tests {\n    use tokio::spawn;\n\
                      #[test]\n    fn t() {\n        tokio::spawn(async {});\n    }\n}\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn allows_a_spawn_inside_a_cfg_test_fn_impl_or_use() {
        let source = "#[cfg(test)]\n#[allow(dead_code)]\nfn helper() -> Vec<u8> {\n\
                      tokio::spawn(async {});\n    vec![]\n}\n\
                      #[cfg(test)]\nimpl X {\n    fn f() { tokio::spawn(async {}); }\n}\n\
                      #[cfg(test)]\nuse tokio::spawn;\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn checks_the_code_after_a_cfg_test_item() {
        let source = "#[cfg(test)]\nmod tests {\n    fn t() { tokio::spawn(async {}); }\n}\n\
                      fn a() { tokio::spawn(async {}); }\n\
                      #[cfg(test)]\nconst N: [u8; 2] = [0; 2];\n\
                      fn b() { tokio::spawn(async {}); }\n";
        assert_eq!(lines(source), vec![5, 8]);
    }

    #[test]
    fn does_not_skip_code_behind_a_cfg_that_is_not_only_test() {
        let source = "#[cfg(any(test, feature = \"test-hooks\"))]\n\
                      fn a() { tokio::spawn(async {}); }\n\
                      #[cfg(not(test))]\nfn b() { tokio::spawn(async {}); }\n";
        assert_eq!(lines(source), vec![2, 4]);
    }

    #[test]
    fn allows_everything_in_a_file_marked_cfg_test() {
        assert_eq!(
            lines("#![cfg(test)]\nfn a() { tokio::spawn(async {}); }\n"),
            NONE
        );
    }

    #[test]
    fn reports_out_of_line_test_modules() {
        let source = "mod real;\n\
                      #[cfg(test)]\nmod tests;\n\
                      #[cfg(test)]\n#[path = \"plan_tests.rs\"]\nmod plan;\n\
                      #[cfg(test)]\nmod inline {\n    mod races;\n    mod deeper {\n        mod leaf;\n    }\n}\n";
        let modules = scan(source).test_modules;
        let found: Vec<(Vec<String>, &str, Option<&str>)> = modules
            .iter()
            .map(|m| (m.parents.clone(), m.name.as_str(), m.path.as_deref()))
            .collect();
        assert_eq!(
            found,
            vec![
                (vec![], "tests", None),
                (vec![], "plan", Some("plan_tests.rs")),
                (vec!["inline".to_owned()], "races", None),
                (vec!["inline".to_owned(), "deeper".to_owned()], "leaf", None),
            ]
        );
    }

    #[test]
    fn resolves_test_modules_to_files_and_folders() {
        let modules = scan("#[cfg(test)]\nmod tests {\n    mod races;\n}\n").test_modules;
        assert_eq!(
            test_paths("src/identity/engine/mod.rs", &modules),
            vec![
                "src/identity/engine/tests/races.rs",
                "src/identity/engine/tests/races/",
            ]
        );
        let modules = scan("#[cfg(test)]\nmod tests;\n").test_modules;
        assert_eq!(
            test_paths("src/protocol/http.rs", &modules),
            vec!["src/protocol/http/tests.rs", "src/protocol/http/tests/"]
        );
        let modules = scan("#[cfg(test)]\n#[path = \"plan_tests.rs\"]\nmod tests;\n").test_modules;
        assert_eq!(
            test_paths("src/cluster/membership_plan.rs", &modules),
            vec!["src/cluster/plan_tests.rs", "src/cluster/plan_tests/",]
        );
    }

    #[test]
    fn a_file_under_a_test_path_is_listed() {
        let paths = ["src/a/tests.rs", "src/a/tests/"];
        assert!(listed("src/a/tests.rs", &paths));
        assert!(listed("src/a/tests/b.rs", &paths));
        assert!(!listed("src/a/tests_helper.rs", &paths));
    }
}
