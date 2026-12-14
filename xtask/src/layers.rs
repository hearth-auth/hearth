use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{Ident, Spacing, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, Expr, ExprLit, Field, FieldValue, ForeignItem, ImplItem, Item, ItemMacro,
    ItemMod, ItemUse, Lit, LitStr, Local, Meta, TraitItem, UseTree, Variant, Visibility,
};

pub const TABLE: &str = "structure/layers";
pub const BASELINE: &str = "structure/layers.baseline";

const LIBRARY: &str = "src/lib.rs";
const BINARY: &str = "src/main.rs";
const SOURCE_ROOT: &str = "src";
const ALIAS_ROUNDS: usize = 16;
const SERDE_PATH_KEYS: [&str; 10] = [
    "with",
    "serialize_with",
    "deserialize_with",
    "default",
    "skip_serializing_if",
    "from",
    "try_from",
    "into",
    "remote",
    "getter",
];

pub struct Finding {
    pub file: String,
    pub line: usize,
    pub module: String,
    pub target: String,
    pub path: String,
    pub allowed: Vec<String>,
    pub suggestion: Option<String>,
}

pub struct Analysis {
    pub findings: Vec<Finding>,
    pub problems: Vec<String>,
    reached: BTreeSet<String>,
}

pub fn check(
    read: &dyn Fn(&str) -> Option<String>,
    tracked: &[String],
    table: &str,
    baseline: &str,
) -> Result<Vec<String>, String> {
    let analysis = analyse(read, table)?;
    let (entries, mut baseline_problems) = parse_baseline(baseline);
    let mut problems = analysis.problems;
    problems.append(&mut baseline_problems);
    let mut used = vec![false; entries.len()];
    for finding in &analysis.findings {
        let listed = entries
            .iter()
            .position(|(_, file, module)| *file == finding.file && *module == finding.target);
        match listed {
            Some(index) => used[index] = true,
            None => problems.push(finding.message()),
        }
    }
    for ((number, file, module), used) in entries.iter().zip(used) {
        if !used {
            problems.push(format!(
                "{BASELINE}:{number}: {file} {module} matches no finding; delete the line"
            ));
        }
    }
    for file in tracked {
        let source = file.starts_with(&format!("{SOURCE_ROOT}/"))
            && std::path::Path::new(file)
                .extension()
                .is_some_and(|extension| extension == "rs")
            && !analysis.reached.contains(file);
        if source {
            problems.push(format!(
                "{file}: no mod reaches this file from {LIBRARY} or {BINARY}; \
                 declare it with mod or delete it"
            ));
        }
    }
    Ok(problems)
}

pub fn analyse(read: &dyn Fn(&str) -> Option<String>, table: &str) -> Result<Analysis, String> {
    let (table, mut problems) = Table::parse(table);
    let library = Walker::root(read, LIBRARY)?.ok_or_else(|| format!("{LIBRARY}: not found"))?;
    let binary = Walker::root(read, BINARY)?;
    let modules = library.modules[0].children.clone();
    problems.extend(table.validate(&modules));
    problems.extend(library.problems.iter().cloned());
    let mut reached = library.reached.clone();
    if let Some(binary) = binary {
        problems.extend(binary.problems);
        reached.extend(binary.reached);
    }
    let collected: Vec<Collector> = library.modules.iter().map(collect).collect();
    let scopes = Scopes::new(&library, &collected);
    let exports = Exports::new(&scopes, &collected);
    let mut findings = Vec::new();
    for (module, found) in collected.iter().enumerate() {
        let Some(scope) = library.modules[module].path.first() else {
            continue;
        };
        let uses = found
            .uses
            .iter()
            .map(|u| (&u.file, u.line, &u.segments, u.leading));
        let references = found
            .references
            .iter()
            .map(|r| (&r.file, r.line, &r.segments, r.leading));
        for (file, line, segments, leading) in uses.chain(references) {
            let target = match scopes.resolve(module, segments, leading) {
                Resolved::PastRoot => {
                    problems.push(format!(
                        "{file}:{line}: {} goes past the crate root",
                        segments.join("::")
                    ));
                    continue;
                }
                Resolved::External => continue,
                Resolved::Path(_, Some(alias)) if alias > 0 => continue,
                Resolved::Path(target, _) => target,
            };
            let Some(top) = target.first() else {
                continue;
            };
            if top == scope || !modules.contains(top) || table.allows(scope, top) {
                continue;
            }
            findings.push(Finding {
                file: file.clone(),
                line,
                module: scope.clone(),
                target: top.clone(),
                path: format!("crate::{}", target.join("::")),
                allowed: table.allowed(scope),
                suggestion: exports.suggestion(&target, scope, &table),
            });
        }
    }
    findings.sort_by(|a, b| (&a.file, a.line, &a.target).cmp(&(&b.file, b.line, &b.target)));
    findings.dedup_by(|a, b| a.file == b.file && a.line == b.line && a.target == b.target);
    problems.dedup();
    Ok(Analysis {
        findings,
        problems,
        reached,
    })
}

impl Finding {
    fn message(&self) -> String {
        let allowed = if self.allowed.is_empty() {
            "no other module".to_owned()
        } else {
            self.allowed.join(", ")
        };
        let suggestion = self
            .suggestion
            .as_ref()
            .map_or_else(String::new, |path| format!("; import {path} instead"));
        format!(
            "{}:{}: {} uses {}; {} is not below {} in {TABLE} ({} may use {allowed}){suggestion}",
            self.file, self.line, self.module, self.path, self.target, self.module, self.module
        )
    }
}

fn parse_baseline(text: &str) -> (Vec<(usize, String, String)>, Vec<String>) {
    let mut entries = Vec::new();
    let mut problems = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields.as_slice() {
            [file, module] => entries.push((index + 1, (*file).to_owned(), (*module).to_owned())),
            _ => problems.push(format!(
                "{BASELINE}:{}: expected `<file> <module>`, found `{line}`",
                index + 1
            )),
        }
    }
    (entries, problems)
}

struct Table {
    tiers: Vec<Vec<String>>,
    lateral: Vec<(String, String)>,
}

impl Table {
    fn parse(text: &str) -> (Self, Vec<String>) {
        let mut table = Self {
            tiers: Vec::new(),
            lateral: Vec::new(),
        };
        let mut problems: Vec<(usize, String)> = Vec::new();
        let mut pairs = Vec::new();
        for (index, raw) in text.lines().enumerate() {
            let number = index + 1;
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if let Some((from, to)) = line.split_once("->") {
                let (from, to) = (from.trim(), to.trim());
                if is_name(from) && is_name(to) {
                    pairs.push((number, from.to_owned(), to.to_owned()));
                    continue;
                }
            } else if line.split_whitespace().all(is_name) {
                let mut tier: Vec<String> = Vec::new();
                for name in line.split_whitespace() {
                    if table.tier(name).is_some() || tier.iter().any(|known| known == name) {
                        problems
                            .push((number, format!("{TABLE}:{number}: {name} is listed twice")));
                    } else {
                        tier.push(name.to_owned());
                    }
                }
                table.tiers.push(tier);
                continue;
            }
            problems.push((
                number,
                format!(
                    "{TABLE}:{number}: expected module names or `<module> -> <module>`, \
                     found `{line}`"
                ),
            ));
        }
        for (number, from, to) in pairs {
            let problem = match (table.tier(&from), table.tier(&to)) {
                (Some(a), Some(b)) if a == b => {
                    table.lateral.push((from, to));
                    continue;
                }
                (Some(_), Some(_)) => format!(
                    "{TABLE}:{number}: {from} -> {to} is a lateral pair across tiers; \
                     a lateral pair names two modules on the same line"
                ),
                _ => format!("{TABLE}:{number}: {from} -> {to} names a module that is on no line"),
            };
            problems.push((number, problem));
        }
        problems.sort_by_key(|(number, _)| *number);
        (table, problems.into_iter().map(|(_, text)| text).collect())
    }

    fn tier(&self, module: &str) -> Option<usize> {
        self.tiers
            .iter()
            .position(|tier| tier.iter().any(|name| name == module))
    }

    fn allows(&self, from: &str, to: &str) -> bool {
        match (self.tier(from), self.tier(to)) {
            (Some(a), Some(b)) => {
                from == to || b > a || self.lateral.iter().any(|(x, y)| x == from && y == to)
            }
            _ => true,
        }
    }

    fn allowed(&self, from: &str) -> Vec<String> {
        let lateral = self
            .lateral
            .iter()
            .filter(|(x, _)| x == from)
            .map(|(_, y)| y.clone());
        let below = self
            .tier(from)
            .map_or_else(Vec::new, |tier| self.tiers[tier + 1..].concat());
        lateral.chain(below).collect()
    }

    fn validate(&self, modules: &BTreeSet<String>) -> Vec<String> {
        let missing = modules
            .iter()
            .filter(|module| self.tier(module).is_none())
            .map(|module| {
                format!("{TABLE}: {module} is a module in {LIBRARY} but on no line; add it")
            });
        let unknown = self
            .tiers
            .iter()
            .flatten()
            .filter(|name| !modules.contains(*name))
            .map(|name| format!("{TABLE}: {name} is not a module in {LIBRARY}"));
        missing.chain(unknown).collect()
    }
}

fn is_name(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

struct Module {
    path: Vec<String>,
    test: bool,
    children: BTreeSet<String>,
    items: Vec<(String, Item)>,
}

#[derive(Default)]
struct Tree {
    modules: Vec<Module>,
    index: BTreeMap<Vec<String>, usize>,
    reached: BTreeSet<String>,
    problems: Vec<String>,
}

struct Walker<'a> {
    read: &'a dyn Fn(&str) -> Option<String>,
    tree: Tree,
}

impl Walker<'_> {
    fn root(read: &dyn Fn(&str) -> Option<String>, file: &str) -> Result<Option<Tree>, String> {
        let Some(source) = read(file) else {
            return Ok(None);
        };
        let mut walker = Walker {
            read,
            tree: Tree::default(),
        };
        walker.load(file, &source, Vec::new(), SOURCE_ROOT, false)?;
        Ok(Some(walker.tree))
    }

    fn load(
        &mut self,
        file: &str,
        source: &str,
        path: Vec<String>,
        dir: &str,
        test: bool,
    ) -> Result<(), String> {
        let parsed = parse(file, source)?;
        self.tree.reached.insert(file.to_owned());
        let test = test || cfg_test(&parsed.attrs);
        let module = self.module(path, test);
        self.items(module, file, parsed.items, dir, &parent(file))
    }

    fn module(&mut self, path: Vec<String>, test: bool) -> usize {
        if let Some(&index) = self.tree.index.get(&path) {
            return index;
        }
        let index = self.tree.modules.len();
        self.tree.index.insert(path.clone(), index);
        self.tree.modules.push(Module {
            path,
            test,
            children: BTreeSet::new(),
            items: Vec::new(),
        });
        index
    }

    fn items(
        &mut self,
        module: usize,
        file: &str,
        items: Vec<Item>,
        dir: &str,
        base: &str,
    ) -> Result<(), String> {
        for item in items {
            match item {
                Item::Mod(child) => self.child(module, file, child, dir, base)?,
                Item::Macro(mac) if mac.mac.path.is_ident("include") => {
                    self.include(module, file, &mac, dir)?;
                }
                other => self.tree.modules[module]
                    .items
                    .push((file.to_owned(), other)),
            }
        }
        Ok(())
    }

    fn child(
        &mut self,
        parent_module: usize,
        file: &str,
        item: ItemMod,
        dir: &str,
        base: &str,
    ) -> Result<(), String> {
        let name = item.ident.to_string();
        let test = self.tree.modules[parent_module].test || cfg_test(&item.attrs);
        self.tree.modules[parent_module]
            .children
            .insert(name.clone());
        let mut path = self.tree.modules[parent_module].path.clone();
        path.push(name.clone());
        let nested = format!("{dir}/{name}");
        if let Some((_, items)) = item.content {
            let module = self.module(path, test);
            return self.items(module, file, items, &nested, &nested);
        }
        let attribute = path_attribute(&item.attrs);
        let candidates = match &attribute {
            Some(relative) => vec![join(base, relative)],
            None => vec![format!("{nested}.rs"), format!("{nested}/mod.rs")],
        };
        for candidate in &candidates {
            if let Some(source) = (self.read)(candidate) {
                let child_dir = if attribute.is_some() || candidate.ends_with("/mod.rs") {
                    parent(candidate)
                } else {
                    nested
                };
                return self.load(candidate, &source, path, &child_dir, test);
            }
        }
        let line = item.ident.span().start().line;
        self.tree.problems.push(format!(
            "{file}:{line}: mod {name}; has no file ({})",
            candidates.join(" or ")
        ));
        Ok(())
    }

    fn include(
        &mut self,
        module: usize,
        file: &str,
        mac: &ItemMacro,
        dir: &str,
    ) -> Result<(), String> {
        let Ok(relative) = mac.mac.parse_body::<LitStr>() else {
            return Ok(());
        };
        let target = join(&parent(file), &relative.value());
        let Some(source) = (self.read)(&target) else {
            return Ok(());
        };
        let parsed = parse(&target, &source)?;
        self.tree.reached.insert(target.clone());
        self.items(module, &target, parsed.items, dir, &parent(&target))
    }
}

fn parse(file: &str, source: &str) -> Result<syn::File, String> {
    syn::parse_file(source)
        .map_err(|error| format!("{file}:{}: {error}", error.span().start().line))
}

fn parent(file: &str) -> String {
    file.rsplit_once('/')
        .map_or_else(String::new, |(dir, _)| dir.to_owned())
}

fn join(base: &str, relative: &str) -> String {
    let mut parts: Vec<&str> = base.split('/').filter(|part| !part.is_empty()).collect();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

fn cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && matches!(&attr.meta, Meta::List(list) if list.tokens.to_string() == "test")
    })
}

fn path_attribute(attrs: &[Attribute]) -> Option<String> {
    attrs.iter().find_map(|attr| match &attr.meta {
        Meta::NameValue(value) if attr.path().is_ident("path") => match &value.value {
            Expr::Lit(ExprLit {
                lit: Lit::Str(text),
                ..
            }) => Some(text.value()),
            _ => None,
        },
        _ => None,
    })
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(item) => &item.attrs,
        Item::Enum(item) => &item.attrs,
        Item::ExternCrate(item) => &item.attrs,
        Item::Fn(item) => &item.attrs,
        Item::ForeignMod(item) => &item.attrs,
        Item::Impl(item) => &item.attrs,
        Item::Macro(item) => &item.attrs,
        Item::Mod(item) => &item.attrs,
        Item::Static(item) => &item.attrs,
        Item::Struct(item) => &item.attrs,
        Item::Trait(item) => &item.attrs,
        Item::TraitAlias(item) => &item.attrs,
        Item::Type(item) => &item.attrs,
        Item::Union(item) => &item.attrs,
        Item::Use(item) => &item.attrs,
        _ => &[],
    }
}

fn item_name(item: &Item) -> Option<&Ident> {
    match item {
        Item::Const(item) => Some(&item.ident),
        Item::Enum(item) => Some(&item.ident),
        Item::Fn(item) => Some(&item.sig.ident),
        Item::Macro(item) => item.ident.as_ref(),
        Item::Static(item) => Some(&item.ident),
        Item::Struct(item) => Some(&item.ident),
        Item::Trait(item) => Some(&item.ident),
        Item::TraitAlias(item) => Some(&item.ident),
        Item::Type(item) => Some(&item.ident),
        Item::Union(item) => Some(&item.ident),
        _ => None,
    }
}

fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(item) => &item.attrs,
        ImplItem::Fn(item) => &item.attrs,
        ImplItem::Type(item) => &item.attrs,
        ImplItem::Macro(item) => &item.attrs,
        _ => &[],
    }
}

fn trait_item_attrs(item: &TraitItem) -> &[Attribute] {
    match item {
        TraitItem::Const(item) => &item.attrs,
        TraitItem::Fn(item) => &item.attrs,
        TraitItem::Type(item) => &item.attrs,
        TraitItem::Macro(item) => &item.attrs,
        _ => &[],
    }
}

fn foreign_item_attrs(item: &ForeignItem) -> &[Attribute] {
    match item {
        ForeignItem::Fn(item) => &item.attrs,
        ForeignItem::Static(item) => &item.attrs,
        ForeignItem::Type(item) => &item.attrs,
        ForeignItem::Macro(item) => &item.attrs,
        _ => &[],
    }
}

enum Import {
    Name(String),
    Glob,
    Hidden,
}

struct Use {
    file: String,
    line: usize,
    segments: Vec<String>,
    leading: bool,
    import: Import,
    public: bool,
}

struct Reference {
    file: String,
    line: usize,
    segments: Vec<String>,
    leading: bool,
}

#[derive(Default)]
struct Collector {
    file: String,
    uses: Vec<Use>,
    references: Vec<Reference>,
    names: BTreeSet<String>,
}

fn collect(module: &Module) -> Collector {
    let mut collector = Collector::default();
    if module.test {
        return collector;
    }
    for (file, item) in &module.items {
        collector.file.clone_from(file);
        if cfg_test(item_attrs(item)) {
            continue;
        }
        if let Some(name) = item_name(item) {
            collector.names.insert(name.to_string());
        }
        collector.visit_item(item);
    }
    collector
}

impl Collector {
    fn use_item(&mut self, item: &ItemUse) {
        let public = !matches!(item.vis, Visibility::Inherited);
        let mut prefix = Vec::new();
        self.use_tree(
            &item.tree,
            &mut prefix,
            item.leading_colon.is_some(),
            public,
        );
    }

    fn use_tree(&mut self, tree: &UseTree, prefix: &mut Vec<String>, leading: bool, public: bool) {
        match tree {
            UseTree::Path(path) => {
                prefix.push(path.ident.to_string());
                self.use_tree(&path.tree, prefix, leading, public);
                prefix.pop();
            }
            UseTree::Name(name) => self.import(prefix, &name.ident, None, leading, public),
            UseTree::Rename(rename) => {
                self.import(prefix, &rename.ident, Some(&rename.rename), leading, public);
            }
            UseTree::Glob(glob) => self.uses.push(Use {
                file: self.file.clone(),
                line: glob.star_token.spans[0].start().line,
                segments: prefix.clone(),
                leading,
                import: Import::Glob,
                public,
            }),
            UseTree::Group(group) => {
                for tree in &group.items {
                    self.use_tree(tree, prefix, leading, public);
                }
            }
        }
    }

    fn import(
        &mut self,
        prefix: &[String],
        ident: &Ident,
        rename: Option<&Ident>,
        leading: bool,
        public: bool,
    ) {
        let mut segments = prefix.to_vec();
        if ident != "self" {
            segments.push(ident.to_string());
        }
        let import = match rename {
            Some(rename) if rename == "_" => Import::Hidden,
            Some(rename) => Import::Name(rename.to_string()),
            None => segments
                .last()
                .map_or(Import::Hidden, |name| Import::Name(name.clone())),
        };
        self.uses.push(Use {
            file: self.file.clone(),
            line: ident.span().start().line,
            segments,
            leading,
            import,
            public,
        });
    }

    fn serde(&mut self, stream: TokenStream) {
        let tokens: Vec<TokenTree> = stream.into_iter().collect();
        for (index, token) in tokens.iter().enumerate() {
            match token {
                TokenTree::Group(group) => self.serde(group.stream()),
                TokenTree::Ident(key) if SERDE_PATH_KEYS.iter().any(|name| key == name) => {
                    let (Some(TokenTree::Punct(eq)), Some(TokenTree::Literal(literal))) =
                        (tokens.get(index + 1), tokens.get(index + 2))
                    else {
                        continue;
                    };
                    if eq.as_char() != '=' {
                        continue;
                    }
                    let literal = TokenStream::from(TokenTree::Literal(literal.clone()));
                    let Ok(text) = syn::parse2::<LitStr>(literal) else {
                        continue;
                    };
                    if let Ok(path) = text.value().parse::<TokenStream>() {
                        self.tokens(path, 1, Some(text.span().start().line));
                    }
                }
                _ => {}
            }
        }
    }

    fn tokens(&mut self, stream: TokenStream, min: usize, line: Option<usize>) {
        let tokens: Vec<TokenTree> = stream.into_iter().collect();
        let mut index = 0;
        while index < tokens.len() {
            if let TokenTree::Group(group) = &tokens[index] {
                self.tokens(group.stream(), min, line);
                index += 1;
                continue;
            }
            let after_colons = index >= 2 && colons_at(&tokens, index - 2);
            match path_at(&tokens, index) {
                Some((segments, at, next)) if !after_colons => {
                    if segments.len() >= min {
                        self.references.push(Reference {
                            file: self.file.clone(),
                            line: line.unwrap_or(at),
                            segments,
                            leading: false,
                        });
                    }
                    index = next;
                }
                _ => index += 1,
            }
        }
    }
}

fn colons_at(tokens: &[TokenTree], index: usize) -> bool {
    matches!(tokens.get(index), Some(TokenTree::Punct(p)) if p.as_char() == ':' && p.spacing() == Spacing::Joint)
        && matches!(tokens.get(index + 1), Some(TokenTree::Punct(p)) if p.as_char() == ':')
}

fn path_at(tokens: &[TokenTree], index: usize) -> Option<(Vec<String>, usize, usize)> {
    let (first, line, mut next) = match tokens.get(index)? {
        TokenTree::Ident(ident) => (ident.to_string(), ident.span().start().line, index + 1),
        TokenTree::Punct(dollar) if dollar.as_char() == '$' => match tokens.get(index + 1)? {
            TokenTree::Ident(ident) if ident == "crate" => {
                ("crate".to_owned(), ident.span().start().line, index + 2)
            }
            _ => return None,
        },
        _ => return None,
    };
    let mut segments = vec![first];
    while colons_at(tokens, next) {
        let Some(TokenTree::Ident(ident)) = tokens.get(next + 2) else {
            break;
        };
        segments.push(ident.to_string());
        next += 3;
    }
    Some((segments, line, next))
}

impl<'ast> Visit<'ast> for Collector {
    fn visit_item(&mut self, item: &'ast Item) {
        if cfg_test(item_attrs(item)) {
            return;
        }
        match item {
            Item::Use(item) => self.use_item(item),
            Item::Mod(_) => {}
            _ => visit::visit_item(self, item),
        }
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if !cfg_test(impl_item_attrs(item)) {
            visit::visit_impl_item(self, item);
        }
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        if !cfg_test(trait_item_attrs(item)) {
            visit::visit_trait_item(self, item);
        }
    }

    fn visit_foreign_item(&mut self, item: &'ast ForeignItem) {
        if !cfg_test(foreign_item_attrs(item)) {
            visit::visit_foreign_item(self, item);
        }
    }

    fn visit_field(&mut self, field: &'ast Field) {
        if !cfg_test(&field.attrs) {
            visit::visit_field(self, field);
        }
    }

    fn visit_variant(&mut self, variant: &'ast Variant) {
        if !cfg_test(&variant.attrs) {
            visit::visit_variant(self, variant);
        }
    }

    fn visit_arm(&mut self, arm: &'ast Arm) {
        if !cfg_test(&arm.attrs) {
            visit::visit_arm(self, arm);
        }
    }

    fn visit_local(&mut self, local: &'ast Local) {
        if !cfg_test(&local.attrs) {
            visit::visit_local(self, local);
        }
    }

    fn visit_field_value(&mut self, field: &'ast FieldValue) {
        if !cfg_test(&field.attrs) {
            visit::visit_field_value(self, field);
        }
    }

    fn visit_visibility(&mut self, _: &'ast Visibility) {}

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if let Meta::List(list) = &attr.meta {
            if attr.path().is_ident("serde") {
                self.serde(list.tokens.clone());
            }
        }
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(first) = path.segments.first() {
            self.references.push(Reference {
                file: self.file.clone(),
                line: first.ident.span().start().line,
                segments: path.segments.iter().map(|s| s.ident.to_string()).collect(),
                leading: path.leading_colon.is_some(),
            });
        }
        visit::visit_path(self, path);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.visit_path(&mac.path);
        self.tokens(mac.tokens.clone(), 2, None);
    }
}

enum Resolved {
    Path(Vec<String>, Option<usize>),
    External,
    PastRoot,
}

struct Scopes<'a> {
    tree: &'a Tree,
    aliases: Vec<BTreeMap<String, Vec<String>>>,
    globs: Vec<Vec<Vec<String>>>,
}

impl<'a> Scopes<'a> {
    fn new(tree: &'a Tree, collected: &[Collector]) -> Self {
        let mut scopes = Self {
            tree,
            aliases: vec![BTreeMap::new(); tree.modules.len()],
            globs: vec![Vec::new(); tree.modules.len()],
        };
        for _ in 0..ALIAS_ROUNDS {
            let mut changed = false;
            for (module, found) in collected.iter().enumerate() {
                for item in &found.uses {
                    let Resolved::Path(target, _) =
                        scopes.resolve(module, &item.segments, item.leading)
                    else {
                        continue;
                    };
                    match &item.import {
                        Import::Name(name) if !scopes.aliases[module].contains_key(name) => {
                            scopes.aliases[module].insert(name.clone(), target);
                            changed = true;
                        }
                        Import::Glob if !scopes.globs[module].contains(&target) => {
                            scopes.globs[module].push(target);
                            changed = true;
                        }
                        _ => {}
                    }
                }
            }
            if !changed {
                break;
            }
        }
        scopes
    }

    fn resolve(&self, module: usize, segments: &[String], leading: bool) -> Resolved {
        let Some(first) = segments.first() else {
            return Resolved::External;
        };
        if leading {
            return Resolved::External;
        }
        let here = &self.tree.modules[module].path;
        match first.as_str() {
            "crate" => Resolved::Path(segments[1..].to_vec(), None),
            "self" => Resolved::Path([here.as_slice(), &segments[1..]].concat(), None),
            "super" => {
                let ups = segments.iter().take_while(|s| *s == "super").count();
                if ups > here.len() {
                    return Resolved::PastRoot;
                }
                let base = &here[..here.len() - ups];
                Resolved::Path([base, &segments[ups..]].concat(), None)
            }
            name => match self.lookup(module, name) {
                Some((target, origin)) => {
                    Resolved::Path([target.as_slice(), &segments[1..]].concat(), origin)
                }
                None => Resolved::External,
            },
        }
    }

    fn lookup(&self, module: usize, name: &str) -> Option<(Vec<String>, Option<usize>)> {
        self.lookup_in(module, name, &mut BTreeSet::new())
    }

    fn lookup_in(
        &self,
        module: usize,
        name: &str,
        seen: &mut BTreeSet<usize>,
    ) -> Option<(Vec<String>, Option<usize>)> {
        if !seen.insert(module) {
            return None;
        }
        let found = &self.tree.modules[module];
        if found.children.contains(name) {
            let mut path = found.path.clone();
            path.push(name.to_owned());
            return Some((path, None));
        }
        if let Some(target) = self.aliases[module].get(name) {
            return Some((target.clone(), Some(target.len())));
        }
        for glob in &self.globs[module] {
            let Some(&inner) = self.tree.index.get(glob) else {
                continue;
            };
            if let Some((target, origin)) = self.lookup_in(inner, name, seen) {
                return Some((target, Some(origin.unwrap_or(glob.len()))));
            }
        }
        None
    }
}

struct Exports<'a> {
    tree: &'a Tree,
    names: Vec<BTreeSet<String>>,
    reexports: Vec<BTreeMap<String, Vec<String>>>,
    globs: Vec<Vec<Vec<String>>>,
}

impl<'a> Exports<'a> {
    fn new(scopes: &Scopes<'a>, collected: &[Collector]) -> Self {
        let mut exports = Self {
            tree: scopes.tree,
            names: collected.iter().map(|found| found.names.clone()).collect(),
            reexports: vec![BTreeMap::new(); collected.len()],
            globs: vec![Vec::new(); collected.len()],
        };
        for (module, found) in collected.iter().enumerate() {
            for item in found.uses.iter().filter(|item| item.public) {
                let Resolved::Path(target, _) =
                    scopes.resolve(module, &item.segments, item.leading)
                else {
                    continue;
                };
                match &item.import {
                    Import::Name(name) => {
                        exports.reexports[module].insert(name.clone(), target);
                    }
                    Import::Glob => exports.globs[module].push(target),
                    Import::Hidden => {}
                }
            }
        }
        exports
    }

    fn definition(&self, path: &[String]) -> Option<Vec<String>> {
        self.definition_in(path, &mut BTreeSet::new())
    }

    fn definition_in(
        &self,
        path: &[String],
        seen: &mut BTreeSet<(usize, String)>,
    ) -> Option<Vec<String>> {
        let mut module = *self.tree.index.get(&Vec::new())?;
        for (index, segment) in path.iter().enumerate() {
            let found = &self.tree.modules[module];
            if found.children.contains(segment) {
                let mut child = found.path.clone();
                child.push(segment.clone());
                module = *self.tree.index.get(&child)?;
                continue;
            }
            return self.item(module, segment, &path[index + 1..], seen);
        }
        Some(path.to_vec())
    }

    fn item(
        &self,
        module: usize,
        name: &str,
        rest: &[String],
        seen: &mut BTreeSet<(usize, String)>,
    ) -> Option<Vec<String>> {
        if !seen.insert((module, name.to_owned())) {
            return None;
        }
        let here = &self.tree.modules[module].path;
        if self.names[module].contains(name) {
            return Some([here.as_slice(), &[name.to_owned()]].concat());
        }
        if let Some(target) = self.reexports[module].get(name) {
            return self.definition_in(&[target.as_slice(), rest].concat(), seen);
        }
        self.globs[module].iter().find_map(|glob| {
            let inner = *self.tree.index.get(glob)?;
            let found = &self.tree.modules[inner];
            if found.children.contains(name) {
                let child = [found.path.as_slice(), &[name.to_owned()], rest].concat();
                return self.definition_in(&child, seen);
            }
            self.item(inner, name, rest, seen)
        })
    }

    fn suggestion(&self, path: &[String], scope: &str, table: &Table) -> Option<String> {
        let canonical = self.definition(path)?;
        let name = canonical.last()?.clone();
        let mut candidates = vec![canonical.clone()];
        for (module, reexports) in self.reexports.iter().enumerate() {
            let here = &self.tree.modules[module].path;
            for alias in reexports.keys() {
                candidates.push([here.as_slice(), std::slice::from_ref(alias)].concat());
            }
            if !self.globs[module].is_empty() {
                candidates.push([here.as_slice(), std::slice::from_ref(&name)].concat());
            }
        }
        candidates
            .into_iter()
            .filter(|candidate| {
                candidate
                    .first()
                    .is_some_and(|top| table.allows(scope, top))
            })
            .filter(|candidate| self.definition(candidate).as_ref() == Some(&canonical))
            .min_by_key(|candidate| (*candidate != canonical, candidate.len()))
            .map(|candidate| format!("crate::{}", candidate.join("::")))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{analyse, check};

    const TABLE: &str = "protocol\n\
                         config backup\n\
                         identity rbac\n\
                         abuse\n\
                         webhook\n\
                         audit\n\
                         cluster\n\
                         storage\n\
                         metrics telemetry codec\n\
                         core\n\
                         identity -> rbac\n";

    const MODULES: [&str; 14] = [
        "abuse",
        "audit",
        "backup",
        "cluster",
        "codec",
        "config",
        "core",
        "identity",
        "metrics",
        "protocol",
        "rbac",
        "storage",
        "telemetry",
        "webhook",
    ];

    const NONE: Vec<String> = Vec::new();

    fn tree(files: &[(&str, &str)]) -> BTreeMap<String, String> {
        let mut map: BTreeMap<String, String> = files
            .iter()
            .map(|(path, source)| ((*path).to_owned(), (*source).to_owned()))
            .collect();
        let mut lib = String::new();
        for module in MODULES {
            lib.push_str("pub mod ");
            lib.push_str(module);
            lib.push_str(";\n");
            let flat = format!("src/{module}.rs");
            let dir = format!("src/{module}/");
            if !map.keys().any(|key| *key == flat || key.starts_with(&dir)) {
                map.insert(flat, String::new());
            }
        }
        map.entry("src/lib.rs".to_owned()).or_insert(lib);
        map
    }

    fn hits(files: &[(&str, &str)]) -> Vec<String> {
        let map = tree(files);
        let analysis = analyse(&|path| map.get(path).cloned(), TABLE).expect("analysis runs");
        analysis
            .findings
            .iter()
            .map(|f| format!("{}:{} {}", f.file, f.line, f.target))
            .collect()
    }

    fn problems_with(files: &[(&str, &str)], table: &str, baseline: &str) -> Vec<String> {
        let map = tree(files);
        let tracked: Vec<String> = map.keys().cloned().collect();
        check(&|path| map.get(path).cloned(), &tracked, table, baseline).expect("check runs")
    }

    fn problems(files: &[(&str, &str)]) -> Vec<String> {
        problems_with(files, TABLE, "")
    }

    #[test]
    fn flags_each_module_a_root_use_group_names() {
        let source =
            "use crate::{\n    core::RealmId,\n    identity::User,\n    webhook::Hook,\n};\n";
        assert_eq!(
            hits(&[("src/rbac/mod.rs", source)]),
            vec!["src/rbac/mod.rs:3 identity"]
        );
    }

    #[test]
    fn resolves_super_chains() {
        let files = [
            ("src/rbac/mod.rs", "mod policy;\n"),
            ("src/rbac/policy.rs", "mod eval;\n"),
            (
                "src/rbac/policy/eval.rs",
                "use super::super::super::identity::User;\nuse super::super::types::Role;\n",
            ),
        ];
        assert_eq!(hits(&files), vec!["src/rbac/policy/eval.rs:1 identity"]);
    }

    #[test]
    fn fails_a_super_past_the_crate_root() {
        let files = [("src/audit/mod.rs", "fn f() {\n    super::super::x();\n}\n")];
        assert_eq!(
            problems(&files),
            vec!["src/audit/mod.rs:2: super::super::x goes past the crate root"]
        );
    }

    #[test]
    fn resolves_super_and_self_inside_an_inline_module() {
        let files = [
            ("src/rbac.rs", "mod engine;\n"),
            (
                "src/rbac/engine.rs",
                "mod inner {\n    fn f() {\n        super::super::super::identity::f();\n        \
                 self::g();\n    }\n    use super::super::identity::User;\n}\n",
            ),
        ];
        assert_eq!(hits(&files), vec!["src/rbac/engine.rs:3 identity"]);
    }

    #[test]
    fn resolves_mod_rs_and_non_mod_rs_files() {
        let files = [
            ("src/identity/mod.rs", "mod types;\nmod store;\n"),
            ("src/identity/types/mod.rs", "mod user;\n"),
            ("src/identity/types/user.rs", "use crate::protocol::Wire;\n"),
            ("src/identity/store.rs", "mod keys;\n"),
            ("src/identity/store/keys.rs", "use crate::config::Keys;\n"),
        ];
        assert_eq!(
            hits(&files),
            vec![
                "src/identity/store/keys.rs:1 config",
                "src/identity/types/user.rs:1 protocol",
            ]
        );
    }

    #[test]
    fn follows_path_attributes() {
        let files = [
            (
                "src/cluster/mod.rs",
                "mod engine;\n#[path = \"engine_calls.rs\"]\nmod calls;\n\
                 mod outer {\n    #[path = \"deep.rs\"]\n    mod deep;\n}\n",
            ),
            (
                "src/cluster/engine.rs",
                "#[path = \"engine_membership.rs\"]\nmod membership;\n",
            ),
            ("src/cluster/engine_calls.rs", "use crate::identity::A;\n"),
            ("src/cluster/engine_membership.rs", "use crate::rbac::B;\n"),
            ("src/cluster/outer/deep.rs", "use crate::audit::C;\n"),
        ];
        assert_eq!(
            hits(&files),
            vec![
                "src/cluster/engine_calls.rs:1 identity",
                "src/cluster/engine_membership.rs:1 rbac",
                "src/cluster/outer/deep.rs:1 audit",
            ]
        );
    }

    #[test]
    fn reads_included_files_and_skips_missing_ones() {
        let files = [
            ("src/cluster/mod.rs", "mod rpc;\n"),
            (
                "src/cluster/rpc.rs",
                "include!(\"generated/v1.rs\");\ninclude!(\"generated/missing.rs\");\n",
            ),
            (
                "src/cluster/generated/v1.rs",
                "pub fn f() -> crate::identity::User {\n    todo!()\n}\n",
            ),
        ];
        assert_eq!(hits(&files), vec!["src/cluster/generated/v1.rs:1 identity"]);
        assert_eq!(problems(&files).len(), 1);
    }

    #[test]
    fn flags_paths_in_types_expressions_and_patterns() {
        let source = "pub struct S {\n    pub user: crate::identity::User,\n}\n\
                      pub fn f(x: Option<crate::rbac::Role>) -> impl crate::audit::Sink {\n\
                      let y = crate::webhook::build();\n\
                      match x {\n        Some(crate::rbac::Role { .. }) => {}\n        None => {}\n    }\n\
                      y\n}\n\
                      impl crate::config::Load for S {}\n";
        assert_eq!(
            hits(&[("src/storage/mod.rs", source)]),
            vec![
                "src/storage/mod.rs:2 identity",
                "src/storage/mod.rs:4 audit",
                "src/storage/mod.rs:4 rbac",
                "src/storage/mod.rs:5 webhook",
                "src/storage/mod.rs:7 rbac",
                "src/storage/mod.rs:12 config",
            ]
        );
    }

    #[test]
    fn flags_paths_in_macros_and_macro_rules() {
        let source = "fn f() {\n\
                      tracing::info!(user = ?crate::identity::current());\n\
                      let v = vec![super::rbac::Role::Admin];\n\
                      assert!(matches!(g(), crate::audit::Kind::A));\n\
                      }\n\
                      macro_rules! m {\n    () => {\n        $crate::webhook::send()\n    };\n}\n\
                      fn h() {\n    let s = format!(\"{}\", \"crate::config::x\");\n}\n";
        assert_eq!(
            hits(&[("src/storage/mod.rs", source)]),
            vec![
                "src/storage/mod.rs:2 identity",
                "src/storage/mod.rs:3 rbac",
                "src/storage/mod.rs:4 audit",
                "src/storage/mod.rs:8 webhook",
            ]
        );
    }

    #[test]
    fn flags_paths_in_serde_attributes() {
        let source = "#[derive(Deserialize)]\n\
                      #[serde(from = \"crate::rbac::Raw\")]\n\
                      pub struct S {\n\
                      #[serde(with = \"crate::protocol::bytes\")]\n\
                      pub a: Vec<u8>,\n\
                      #[serde(default, deserialize_with = \"crate::config::de\")]\n\
                      pub b: u8,\n\
                      #[serde(rename = \"crate::identity::x\")]\n\
                      pub c: u8,\n\
                      }\n";
        assert_eq!(
            hits(&[("src/cluster/mod.rs", source)]),
            vec![
                "src/cluster/mod.rs:2 rbac",
                "src/cluster/mod.rs:4 protocol",
                "src/cluster/mod.rs:6 config",
            ]
        );
    }

    #[test]
    fn ignores_pub_in_visibility() {
        let source = "pub(in crate::identity) struct A;\npub(crate) fn f() {}\n";
        assert_eq!(hits(&[("src/rbac/mod.rs", source)]), NONE);
    }

    #[test]
    fn follows_globs_renames_and_aliases() {
        let source = "use crate::identity::*;\n\
                      use crate::audit::{self as log, Sink as AuditSink};\n\
                      use crate as root;\n\
                      use root::protocol as proto;\n\
                      fn f() {\n    root::config::load();\n    proto::serve();\n    log::write();\n}\n\
                      mod inner {\n    use super::*;\n    fn g() {\n        root::backup::run();\n    }\n}\n";
        assert_eq!(
            hits(&[("src/rbac/mod.rs", source)]),
            vec![
                "src/rbac/mod.rs:1 identity",
                "src/rbac/mod.rs:4 protocol",
                "src/rbac/mod.rs:6 config",
                "src/rbac/mod.rs:13 backup",
            ]
        );
    }

    #[test]
    fn skips_exactly_cfg_test_and_checks_wider_cfgs() {
        let files = [
            (
                "src/rbac/mod.rs",
                "#[cfg(test)]\nmod tests {\n    use crate::identity::User;\n}\n\
                 #[cfg(test)]\nfn helper() {\n    crate::identity::f();\n}\n\
                 #[cfg(any(test, feature = \"test-hooks\"))]\nfn hook() {\n    crate::identity::f();\n}\n\
                 mod unit;\n#[cfg(test)]\nmod more;\n\
                 impl S {\n    #[cfg(test)]\n    fn t(&self) -> crate::protocol::X {\n        todo!()\n    }\n}\n",
            ),
            ("src/rbac/unit.rs", "#![cfg(test)]\nuse crate::identity::User;\n"),
            ("src/rbac/more.rs", "use crate::identity::User;\n"),
        ];
        assert_eq!(hits(&files), vec!["src/rbac/mod.rs:11 identity"]);
    }

    #[test]
    fn allows_lower_modules_lateral_pairs_and_the_module_itself() {
        let files = [
            (
                "src/identity/mod.rs",
                "use crate::rbac::Role;\nuse crate::core::RealmId;\nuse crate::storage::Store;\n\
                 use crate::identity::User;\nuse self::User as U;\npub struct User;\n",
            ),
            (
                "src/core/mod.rs",
                "pub struct RealmId;\nuse crate::core::RealmId as R;\n",
            ),
        ];
        assert_eq!(hits(&files), NONE);
    }

    #[test]
    fn writes_what_is_wrong_and_suggests_an_allowed_import() {
        let files = [
            ("src/core/mod.rs", "pub mod claims;\n"),
            (
                "src/core/claims.rs",
                "pub enum ClientTrustLevel {\n    A,\n}\n",
            ),
            (
                "src/identity/mod.rs",
                "mod oidc;\npub use oidc::*;\n\
                 pub use crate::core::claims::ClientTrustLevel as TrustLevel;\npub struct User;\n",
            ),
            (
                "src/identity/oidc.rs",
                "pub use crate::core::claims::ClientTrustLevel;\n",
            ),
            (
                "src/rbac/mod.rs",
                "use crate::identity::ClientTrustLevel;\nuse crate::identity::TrustLevel;\n\
                 use crate::identity::User;\n",
            ),
        ];
        let allowed = "(rbac may use abuse, webhook, audit, cluster, storage, metrics, telemetry, \
                       codec, core)";
        assert_eq!(
            problems(&files),
            vec![
                format!(
                    "src/rbac/mod.rs:1: rbac uses crate::identity::ClientTrustLevel; identity is not \
                     below rbac in structure/layers {allowed}; import \
                     crate::core::claims::ClientTrustLevel instead"
                ),
                format!(
                    "src/rbac/mod.rs:2: rbac uses crate::identity::TrustLevel; identity is not \
                     below rbac in structure/layers {allowed}; import \
                     crate::core::claims::ClientTrustLevel instead"
                ),
                format!(
                    "src/rbac/mod.rs:3: rbac uses crate::identity::User; identity is not \
                     below rbac in structure/layers {allowed}"
                ),
            ]
        );
    }

    #[test]
    fn names_the_lateral_pair_and_the_bottom_module_in_the_message() {
        let files = [
            ("src/core/mod.rs", "use crate::storage::Store;\n"),
            ("src/identity/mod.rs", "use crate::protocol::Wire;\n"),
        ];
        assert_eq!(
            problems(&files),
            vec![
                "src/core/mod.rs:1: core uses crate::storage::Store; storage is not below core \
                 in structure/layers (core may use no other module)",
                "src/identity/mod.rs:1: identity uses crate::protocol::Wire; protocol is not \
                 below identity in structure/layers (identity may use rbac, abuse, webhook, \
                 audit, cluster, storage, metrics, telemetry, codec, core)",
            ]
        );
    }

    #[test]
    fn validates_the_layer_table() {
        let table = "protocol config backup\n\
                     identity rbac ghost\n\
                     abuse webhook audit cluster\n\
                     storage metrics telemetry\n\
                     core core\n\
                     identity -> rbac\n\
                     identity -> core\n\
                     rbac -> phantom\n\
                     identity => rbac\n";
        assert_eq!(
            problems_with(&[], table, ""),
            vec![
                "structure/layers:5: core is listed twice",
                "structure/layers:7: identity -> core is a lateral pair across tiers; a lateral \
                 pair names two modules on the same line",
                "structure/layers:8: rbac -> phantom names a module that is on no line",
                "structure/layers:9: expected module names or `<module> -> <module>`, found \
                 `identity => rbac`",
                "structure/layers: codec is a module in src/lib.rs but on no line; add it",
                "structure/layers: ghost is not a module in src/lib.rs",
            ]
        );
    }

    #[test]
    fn baseline_hides_listed_findings_and_fails_stale_entries() {
        let files = [(
            "src/rbac/mod.rs",
            "use crate::identity::User;\nuse crate::protocol::Wire;\n",
        )];
        let baseline = "src/rbac/mod.rs identity\nsrc/audit/mod.rs identity\nsrc/rbac/mod.rs\n";
        assert_eq!(
            problems_with(&files, TABLE, baseline),
            vec![
                "structure/layers.baseline:3: expected `<file> <module>`, found `src/rbac/mod.rs`"
                    .to_owned(),
                "src/rbac/mod.rs:2: rbac uses crate::protocol::Wire; protocol is not below rbac \
                 in structure/layers (rbac may use abuse, webhook, audit, cluster, storage, \
                 metrics, telemetry, codec, core)"
                    .to_owned(),
                "structure/layers.baseline:2: src/audit/mod.rs identity matches no finding; \
                 delete the line"
                    .to_owned(),
            ]
        );
    }

    #[test]
    fn reports_unreachable_files_and_missing_module_files() {
        let files = [
            ("src/rbac/mod.rs", "mod missing;\n"),
            ("src/rbac/orphan.rs", "pub fn f() {}\n"),
            ("src/main.rs", "mod cli;\n"),
            (
                "src/cli.rs",
                "use hearth::identity::User;\nuse crate::x::Y;\n",
            ),
        ];
        assert_eq!(
            problems(&files),
            vec![
                "src/rbac/mod.rs:1: mod missing; has no file (src/rbac/missing.rs or \
                 src/rbac/missing/mod.rs)",
                "src/rbac/orphan.rs: no mod reaches this file from src/lib.rs or src/main.rs; \
                 declare it with mod or delete it",
            ]
        );
    }
}
