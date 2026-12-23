use std::fs;
use std::path::{Path, PathBuf};

fn collect_html(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_html(&path, out);
        } else if path.extension().is_some_and(|e| e == "html") {
            out.push(path);
        }
    }
}

#[test]
fn no_text_white_in_templates() {
    let templates = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
    let mut files = Vec::new();
    collect_html(&templates, &mut files);
    assert!(
        !files.is_empty(),
        "no templates found under {} — did the path change?",
        templates.display()
    );

    let mut offenders = Vec::new();
    for file in &files {
        let contents = fs::read_to_string(file).expect("template should be readable");
        for (idx, line) in contents.lines().enumerate() {
            if line.contains("text-white") {
                let rel = file.strip_prefix(&templates).unwrap_or(file);
                offenders.push(format!("templates/{}:{}", rel.display(), idx + 1));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "`text-white` is banned by docs/dev/THEME.md (use a `graphite-*` token instead); found at:\n{}",
        offenders.join("\n")
    );
}

fn without_comments(contents: &str) -> String {
    let mut out = String::with_capacity(contents.len());
    let mut rest = contents;
    while let Some((start, open, close)) = [("{#", "#}"), ("<!--", "-->")]
        .iter()
        .filter_map(|(open, close)| rest.find(open).map(|at| (at, *open, *close)))
        .min_by_key(|(at, _, _)| *at)
    {
        out.push_str(&rest[..start]);
        let body = &rest[start + open.len()..];
        let end = body.find(close).map_or(body.len(), |at| at + close.len());
        out.extend(body[..end].chars().filter(|c| *c == '\n'));
        rest = &body[end..];
    }
    out.push_str(rest);
    out
}

fn hex_colour_at(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    (0..bytes.len()).find(|&at| {
        let before_ok = at == 0 || b"\"' :(,=".contains(&bytes[at - 1]);
        let digits = bytes[at + 1..]
            .iter()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        let after = bytes.get(at + 1 + digits);
        bytes[at] == b'#'
            && before_ok
            && matches!(digits, 3 | 4 | 6 | 8)
            && !after.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    })
}

fn offending_lines(dirs: &[&str], offends: impl Fn(&str) -> bool) -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for dir in dirs {
        collect_html(&root.join(dir), &mut files);
    }
    assert!(!files.is_empty(), "no templates found under {dirs:?}");
    let mut offenders = Vec::new();
    for file in &files {
        let contents = fs::read_to_string(file).expect("template should be readable");
        for (idx, line) in without_comments(&contents).lines().enumerate() {
            if offends(line) {
                let rel = file.strip_prefix(root).unwrap_or(file);
                offenders.push(format!("{}:{}", rel.display(), idx + 1));
            }
        }
    }
    offenders
}

#[test]
fn hex_colour_scan_finds_colours_and_skips_ids_and_issue_numbers() {
    assert_eq!(hex_colour_at(r##"<circle fill="#e8743b"/>"##), Some(14));
    assert_eq!(hex_colour_at("color: #fff;"), Some(7));
    assert_eq!(hex_colour_at(r##"data-target="#add-role-1""##), None);
    assert_eq!(hex_colour_at(r##"<a href="#main">"##), None);
    assert_eq!(hex_colour_at("item #12345 of a list"), None);
    assert_eq!(
        without_comments("a {# #644 #} b <!-- #fff --> c\n{# x\n#}d"),
        "a  b  c\n\nd"
    );
}

#[test]
fn no_dark_variants_in_templates() {
    let offenders = offending_lines(&["templates/ui", "templates/dev"], |line| {
        line.contains("dark:")
    });
    assert!(
        offenders.is_empty(),
        "`dark:` variants are banned by docs/dev/THEME.md (Hearth is dark-mode only); found at:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn no_raw_hex_colours_in_ui_templates() {
    let offenders = offending_lines(&["templates/ui", "templates/dev"], |line| {
        hex_colour_at(line).is_some()
    });
    assert!(
        offenders.is_empty(),
        "raw hex colours are banned outside ui/tailwind.config.js by docs/dev/THEME.md \
         (add a colour token there and use its class); found at:\n{}",
        offenders.join("\n")
    );
}

fn has_a_pattern_that_browsers_ignore(line: &str) -> bool {
    line.split("pattern=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .any(|pattern| pattern.replace("\\-", "").contains("-]"))
}

#[test]
fn form_patterns_are_valid_in_browsers() {
    assert!(has_a_pattern_that_browsers_ignore(r#"pattern="[a-z_-]+""#));
    assert!(!has_a_pattern_that_browsers_ignore(
        r#"pattern="[a-z_\-]+""#
    ));
    let offenders = offending_lines(&["templates"], has_a_pattern_that_browsers_ignore);
    assert!(
        offenders.is_empty(),
        "browsers read `pattern` with the `v` flag and ignore one with a bare `-` before `]`: \
         write `\\-`; found at:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn every_template_is_used() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let templates = root.join("templates");
    let mut files = Vec::new();
    collect_html(&templates, &mut files);
    assert!(!files.is_empty(), "no templates found");

    let mut users = files.clone();
    let mut dirs = vec![root.join("src")];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).expect("read src").flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                users.push(path);
            }
        }
    }
    let texts: Vec<(PathBuf, String)> = users
        .into_iter()
        .map(|p| {
            let text = fs::read_to_string(&p).expect("readable source");
            (p, text)
        })
        .collect();

    let unused: Vec<String> = files
        .iter()
        .filter_map(|file| {
            let name = file.strip_prefix(&templates).ok()?.to_str()?.to_string();
            let used = texts.iter().any(|(p, t)| p != file && t.contains(&name));
            (!used).then_some(name)
        })
        .collect();
    assert!(
        unused.is_empty(),
        "no code or template renders these:\n{}",
        unused.join("\n")
    );
}
