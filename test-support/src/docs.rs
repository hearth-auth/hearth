use std::path::{Path, PathBuf};

pub const BEING_CORRECTED: &[&str] = &[
    "docs/guides/auditing.md",
    "docs/guides/configuration-reference.md",
    "docs/guides/migrating-from-auth0.md",
    "docs/guides/migrating-from-keycloak.md",
    "docs/guides/rbac.mdx",
    "docs/guides/security-hardening.md",
];

pub struct Page {
    pub name: String,
    pub text: String,
}

pub struct Block {
    pub page: String,
    pub line: usize,
    pub language: String,
    pub body: String,
}

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("test-support sits in the repository root")
        .to_path_buf()
}

pub fn pages() -> Vec<Page> {
    let root = repo_root();
    let mut found = Vec::new();
    let mut open = vec![root.join("docs/guides")];
    while let Some(dir) = open.pop() {
        for entry in std::fs::read_dir(&dir).expect("a directory of guides") {
            let path = entry.expect("a directory entry").path();
            let published = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| !n.starts_with('_'));
            if path.is_dir() {
                open.push(path);
            } else if published && path.extension().is_some_and(|e| e == "md" || e == "mdx") {
                found.push(path);
            }
        }
    }
    found.extend(["README.md", "docs/STATUS.md", "deploy/README.md"].map(|p| root.join(p)));
    found.sort();
    let pages: Vec<Page> = found
        .iter()
        .map(|path| Page {
            name: path
                .strip_prefix(&root)
                .expect("a page of this repository")
                .display()
                .to_string(),
            text: std::fs::read_to_string(path).expect("a readable page"),
        })
        .collect();
    assert!(pages.len() >= 45, "only {} pages found", pages.len());
    pages
}

pub fn blocks(page: &Page) -> Vec<Block> {
    let mut found = Vec::new();
    let mut lines = page.text.lines().enumerate();
    while let Some((number, line)) = lines.next() {
        let indent = line.len() - line.trim_start().len();
        let Some(language) = line.trim_start().strip_prefix("```") else {
            continue;
        };
        let body: Vec<&str> = lines
            .by_ref()
            .map(|(_, l)| l)
            .take_while(|l| l.trim() != "```")
            .map(|l| match l.get(..indent) {
                Some(margin) if margin.trim().is_empty() => &l[indent..],
                _ => l.trim_start(),
            })
            .collect();
        found.push(Block {
            page: page.name.clone(),
            line: number + 2,
            language: language
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_string(),
            body: body.join("\n"),
        });
    }
    found
}
