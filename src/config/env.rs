use crate::config::error::ConfigError;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct EnvVarWarning {
    pub var_name: String,
    pub kind: EnvVarWarningKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvVarWarningKind {
    Missing,
    Empty,
    Unrepresentable,
}

impl EnvVarWarning {
    #[must_use]
    pub fn kind_label(&self) -> &'static str {
        match self.kind {
            EnvVarWarningKind::Missing => "not set (substituted empty string)",
            EnvVarWarningKind::Empty => "set but empty (possible misconfiguration)",
            EnvVarWarningKind::Unrepresentable => {
                "not substituted: its value cannot be placed there safely — quote the whole \
                 YAML value in double quotes"
            }
        }
    }
}

pub(crate) fn substitute_env_vars(input: &str) -> (String, Vec<EnvVarWarning>) {
    substitute_with(input, |name| std::env::var(name).ok())
}

pub(crate) fn substitute_with(
    input: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> (String, Vec<EnvVarWarning>) {
    let mut result = String::with_capacity(input.len());
    let mut warnings = Vec::new();
    let mut chars = input.chars().peekable();
    let mut lex = YamlLex::new();

    while let Some(ch) = chars.next() {
        if ch == '$' && chars.peek() == Some(&'{') && lex.substitutes_here() {
            let mut here = lex.clone();
            here.note_non_space();
            let context = here.context();
            let at_scalar_start = here.at_scalar_start();
            let whole_scalar = at_scalar_start && reference_ends_scalar(&chars, lex.flow_depth);
            chars.next();

            let mut raw = String::new();
            let mut found_close = false;
            for c in chars.by_ref() {
                if c == '}' {
                    found_close = true;
                    break;
                }
                raw.push(c);
            }

            if !found_close || raw.is_empty() {
                let mut literal = String::from("${");
                literal.push_str(&raw);
                if found_close {
                    literal.push('}');
                }
                let mut rest = literal.chars().peekable();
                while let Some(c) = rest.next() {
                    lex.step(c, rest.peek().copied());
                    result.push(c);
                }
                continue;
            }

            let (var_name, default_value) = match raw.find(":-") {
                Some(pos) => (&raw[..pos], Some(&raw[pos + 2..])),
                None => (raw.as_str(), None),
            };
            let value = match lookup(var_name) {
                Some(value) if !value.is_empty() => Some(value),
                Some(_empty) => default_value.map(str::to_string).or_else(|| {
                    warnings.push(EnvVarWarning {
                        var_name: var_name.to_string(),
                        kind: EnvVarWarningKind::Empty,
                    });
                    None
                }),
                None => default_value.map(str::to_string).or_else(|| {
                    warnings.push(EnvVarWarning {
                        var_name: var_name.to_string(),
                        kind: EnvVarWarningKind::Missing,
                    });
                    None
                }),
            };
            if let Some(value) = value {
                match splice(&value, context, at_scalar_start, whole_scalar, &here) {
                    Some(spelled) if spelled.is_empty() => {}
                    Some(spelled) => {
                        result.push_str(&spelled);
                        here.after_substitution(context);
                        lex = here;
                    }
                    None => warnings.push(EnvVarWarning {
                        var_name: var_name.to_string(),
                        kind: EnvVarWarningKind::Unrepresentable,
                    }),
                }
            }
            continue;
        }

        lex.step(ch, chars.peek().copied());
        result.push(ch);
    }

    (result, warnings)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpliceContext {
    Plain,
    SingleQuoted,
    DoubleQuoted,
    Block,
}

#[derive(Clone)]
struct YamlLex {
    quote: Option<SpliceContext>,
    in_comment: bool,
    prev_was_space: bool,
    scalar_start: bool,
    in_plain: bool,
    flow_depth: usize,
    escape_next: bool,
    single_escape: bool,
    leading_spaces: Option<usize>,
    column: usize,
    scalar_column: usize,
    line_indent: usize,
    block_pending: bool,
    block_parent: Option<usize>,
    in_block_line: bool,
}

impl YamlLex {
    fn new() -> Self {
        Self {
            quote: None,
            in_comment: false,
            prev_was_space: true,
            scalar_start: true,
            in_plain: false,
            flow_depth: 0,
            escape_next: false,
            single_escape: false,
            leading_spaces: Some(0),
            column: 0,
            scalar_column: 0,
            line_indent: 0,
            block_pending: false,
            block_parent: None,
            in_block_line: false,
        }
    }

    fn substitutes_here(&self) -> bool {
        !self.in_comment
    }

    fn context(&self) -> SpliceContext {
        if self.in_block_line {
            SpliceContext::Block
        } else {
            self.quote.unwrap_or(SpliceContext::Plain)
        }
    }

    fn at_scalar_start(&self) -> bool {
        self.quote.is_none() && !self.in_block_line && self.scalar_start && !self.in_plain
    }

    fn after_substitution(&mut self, context: SpliceContext) {
        if context == SpliceContext::Plain {
            if self.scalar_start && !self.in_plain {
                self.scalar_column = self.column;
            }
            self.scalar_start = false;
            self.in_plain = true;
            self.prev_was_space = false;
        }
        self.note_non_space();
    }

    fn note_non_space(&mut self) {
        if let Some(spaces) = self.leading_spaces.take() {
            self.line_indent = spaces;
            if let Some(parent) = self.block_parent {
                if spaces > parent {
                    self.in_block_line = true;
                } else {
                    self.block_parent = None;
                }
            }
        }
    }

    fn newline(&mut self) {
        self.column = 0;
        self.escape_next = false;
        self.in_comment = false;
        self.prev_was_space = true;
        if self.quote.is_none() {
            self.scalar_start = true;
            self.in_plain = false;
        }
        if self.block_pending {
            self.block_pending = false;
            self.block_parent = Some(self.line_indent);
        }
        self.in_block_line = false;
        self.leading_spaces = Some(0);
    }

    fn step(&mut self, ch: char, next: Option<char>) {
        if ch == '\n' {
            self.newline();
            return;
        }
        if ch == '\r' && next == Some('\n') {
            return;
        }
        let column = self.column;
        self.column += 1;
        if let Some(spaces) = self.leading_spaces.as_mut() {
            if ch == ' ' {
                *spaces += 1;
                return;
            }
            self.note_non_space();
        }
        if self.in_comment || self.in_block_line {
            return;
        }
        match self.quote {
            Some(SpliceContext::DoubleQuoted) => {
                if self.escape_next {
                    self.escape_next = false;
                } else if ch == '\\' {
                    self.escape_next = true;
                } else if ch == '"' {
                    self.close_quote();
                }
                return;
            }
            Some(_) => {
                if ch == '\'' {
                    if self.single_escape {
                        self.single_escape = false;
                    } else if next == Some('\'') {
                        self.single_escape = true;
                    } else {
                        self.close_quote();
                    }
                }
                return;
            }
            None => {}
        }
        if ch == '#' && self.prev_was_space {
            self.in_comment = true;
            return;
        }
        if ch.is_whitespace() {
            self.prev_was_space = true;
            return;
        }
        self.prev_was_space = false;
        let next_is_space = next.is_none_or(char::is_whitespace);

        if self.scalar_start && !self.in_plain {
            self.scalar_column = column;
            match ch {
                '\'' => {
                    self.quote = Some(SpliceContext::SingleQuoted);
                    self.scalar_start = false;
                    return;
                }
                '"' => {
                    self.quote = Some(SpliceContext::DoubleQuoted);
                    self.scalar_start = false;
                    return;
                }
                '[' | '{' => {
                    self.flow_depth += 1;
                    return;
                }
                '-' | '?' if next_is_space => {
                    if self.flow_depth == 0 {
                        self.line_indent = column;
                    }
                    return;
                }
                '|' | '>' if self.flow_depth == 0 => {
                    self.block_pending = true;
                    self.scalar_start = false;
                    self.in_plain = true;
                    return;
                }
                _ => {
                    self.scalar_start = false;
                    self.in_plain = true;
                }
            }
        }
        match ch {
            ':' if next_is_space => {
                if self.flow_depth == 0 {
                    self.line_indent = self.scalar_column;
                }
                self.scalar_start = true;
                self.in_plain = false;
            }
            ',' if self.flow_depth > 0 => {
                self.scalar_start = true;
                self.in_plain = false;
            }
            ']' | '}' if self.flow_depth > 0 => {
                self.flow_depth -= 1;
                self.scalar_start = false;
                self.in_plain = true;
            }
            _ => {}
        }
    }

    fn close_quote(&mut self) {
        self.quote = None;
        self.scalar_start = false;
        self.in_plain = true;
    }
}

fn reference_ends_scalar(
    chars: &std::iter::Peekable<std::str::Chars<'_>>,
    flow_depth: usize,
) -> bool {
    let mut rest = chars.clone();
    rest.next();
    if !rest.by_ref().any(|c| c == '}') {
        return false;
    }
    let mut saw_space = false;
    for c in rest {
        match c {
            ' ' | '\t' => saw_space = true,
            '\n' | '\r' => return true,
            '#' => return saw_space,
            ',' | ']' | '}' => return flow_depth > 0,
            _ => return false,
        }
    }
    true
}

fn splice(
    value: &str,
    context: SpliceContext,
    at_scalar_start: bool,
    whole_scalar: bool,
    lex: &YamlLex,
) -> Option<String> {
    match context {
        SpliceContext::DoubleQuoted => Some(escape_double_quoted(value)),
        SpliceContext::SingleQuoted => {
            (!value.chars().any(char::is_control)).then(|| value.replace('\'', "''"))
        }
        SpliceContext::Block => (!value.contains(['\n', '\r'])).then(|| value.to_string()),
        SpliceContext::Plain => {
            let starts_comment = lex.prev_was_space && value.starts_with('#');
            if !starts_comment && plain_safe(value, at_scalar_start, lex.flow_depth > 0) {
                Some(value.to_string())
            } else if whole_scalar {
                Some(format!("\"{}\"", escape_double_quoted(value)))
            } else {
                None
            }
        }
    }
}

fn plain_safe(value: &str, at_scalar_start: bool, in_flow: bool) -> bool {
    if value.is_empty() {
        return true;
    }
    if value.chars().any(char::is_control)
        || value.contains(": ")
        || value.contains(" #")
        || value.ends_with(':')
        || value.starts_with(char::is_whitespace)
        || value.ends_with(char::is_whitespace)
    {
        return false;
    }
    if in_flow && value.contains([',', '[', ']', '{', '}']) {
        return false;
    }
    if at_scalar_start {
        let indicator = value.starts_with([
            '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@',
            '`',
        ]);
        if indicator || value == "-" || value.starts_with("- ") {
            return false;
        }
    }
    true
}

fn escape_double_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn load_dotenv(path: &Path) -> Result<(), ConfigError> {
    let content = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(ConfigError::FileRead(e)),
    };

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();

        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let line = line
            .strip_prefix("export")
            .and_then(|rest| {
                let trimmed = rest.trim_start();
                if trimmed.len() < rest.len() {
                    Some(trimmed)
                } else {
                    None
                }
            })
            .unwrap_or(line);

        let eq = line.find('=').ok_or_else(|| ConfigError::DotenvParse {
            line: line_no,
            message: format!("expected KEY=VALUE, got: {line:?}"),
        })?;

        let key = line[..eq].trim_end();
        if key.is_empty() {
            return Err(ConfigError::DotenvParse {
                line: line_no,
                message: "key must not be empty".to_string(),
            });
        }

        let value = parse_dotenv_value(&line[eq + 1..]);

        if std::env::var(key).is_err() {
            std::env::set_var(key, &value);
        }
    }

    Ok(())
}

fn parse_dotenv_value(raw: &str) -> String {
    let s = raw.trim_start();

    if let Some(inner) = s.strip_prefix('"') {
        parse_double_quoted(inner)
    } else if let Some(inner) = s.strip_prefix('\'') {
        inner
            .split_once('\'')
            .map_or_else(|| inner.to_string(), |(v, _)| v.to_string())
    } else {
        strip_inline_comment(s).trim_end().to_string()
    }
}

fn parse_double_quoted(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => match chars.next() {
                Some('n') => result.push('\n'),
                Some('r') => result.push('\r'),
                Some('t') => result.push('\t'),
                Some(other) => result.push(other),
                None => break,
            },
            other => result.push(other),
        }
    }
    result
}

fn strip_inline_comment(s: &str) -> &str {
    if s.starts_with('#') {
        return "";
    }
    match s.find(" #") {
        Some(pos) => &s[..pos],
        None => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_var_substitution_in_yaml() {
        std::env::set_var("HEARTH_TEST_DIR", "/tmp/hearth-test");
        let input = "data_dir: ${HEARTH_TEST_DIR}/storage";
        let (result, warnings) = substitute_env_vars(input);
        assert_eq!(result, "data_dir: /tmp/hearth-test/storage");
        assert!(warnings.is_empty());
        std::env::remove_var("HEARTH_TEST_DIR");
    }

    #[test]
    fn missing_env_var_warns_not_errors() {
        std::env::remove_var("HEARTH_NONEXISTENT_VAR_FOR_TEST");
        let input = "path: ${HEARTH_NONEXISTENT_VAR_FOR_TEST}";
        let (result, warnings) = substitute_env_vars(input);
        assert_eq!(result, "path: ");
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].var_name, "HEARTH_NONEXISTENT_VAR_FOR_TEST");
        assert_eq!(warnings[0].kind, EnvVarWarningKind::Missing);
    }

    #[test]
    fn empty_env_var_warns() {
        std::env::set_var("HEARTH_EMPTY_VAR_TEST", "");
        let input = "val: ${HEARTH_EMPTY_VAR_TEST}";
        let (result, warnings) = substitute_env_vars(input);
        assert_eq!(result, "val: ");
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].var_name, "HEARTH_EMPTY_VAR_TEST");
        assert_eq!(warnings[0].kind, EnvVarWarningKind::Empty);
        std::env::remove_var("HEARTH_EMPTY_VAR_TEST");
    }

    #[test]
    fn no_substitution_when_no_vars() {
        let input = "server:\n  port: 8420\n  bind: 127.0.0.1";
        let (result, warnings) = substitute_env_vars(input);
        assert_eq!(result, input);
        assert!(warnings.is_empty());
    }

    #[test]
    fn multiple_vars_substituted() {
        std::env::set_var("HEARTH_TEST_HOST", "0.0.0.0");
        std::env::set_var("HEARTH_TEST_PORT", "9090");
        let input = "host: ${HEARTH_TEST_HOST}\nport: ${HEARTH_TEST_PORT}";
        let (result, warnings) = substitute_env_vars(input);
        assert_eq!(result, "host: 0.0.0.0\nport: 9090");
        assert!(warnings.is_empty());
        std::env::remove_var("HEARTH_TEST_HOST");
        std::env::remove_var("HEARTH_TEST_PORT");
    }

    #[test]
    fn empty_braces_pass_through() {
        let input = "value: ${}";
        let (result, warnings) = substitute_env_vars(input);
        assert_eq!(result, "value: ${}");
        assert!(warnings.is_empty());
    }

    #[test]
    fn unclosed_brace_passes_through() {
        let input = "value: ${UNCLOSED";
        let (result, warnings) = substitute_env_vars(input);
        assert_eq!(result, "value: ${UNCLOSED");
        assert!(warnings.is_empty());
    }

    #[test]
    fn dollar_without_brace_passes_through() {
        let input = "price: $100";
        let (result, warnings) = substitute_env_vars(input);
        assert_eq!(result, "price: $100");
        assert!(warnings.is_empty());
    }

    #[test]
    fn env_var_with_default_when_unset() {
        std::env::remove_var("HEARTH_DEFAULT_UNSET_TEST");
        let input = "bind: ${HEARTH_DEFAULT_UNSET_TEST:-127.0.0.1}";
        let (result, warnings) = substitute_env_vars(input);
        assert_eq!(result, "bind: 127.0.0.1");
        assert!(warnings.is_empty(), "default should suppress warning");
    }

    #[test]
    fn env_var_with_default_when_set() {
        std::env::set_var("HEARTH_DEFAULT_SET_TEST", "0.0.0.0");
        let input = "bind: ${HEARTH_DEFAULT_SET_TEST:-127.0.0.1}";
        let (result, warnings) = substitute_env_vars(input);
        assert_eq!(result, "bind: 0.0.0.0");
        assert!(warnings.is_empty());
        std::env::remove_var("HEARTH_DEFAULT_SET_TEST");
    }

    #[test]
    fn env_var_with_default_when_empty() {
        std::env::set_var("HEARTH_DEFAULT_EMPTY_TEST", "");
        let input = "bind: ${HEARTH_DEFAULT_EMPTY_TEST:-127.0.0.1}";
        let (result, warnings) = substitute_env_vars(input);
        assert_eq!(result, "bind: 127.0.0.1");
        assert!(
            warnings.is_empty(),
            "empty var with default should not warn"
        );
        std::env::remove_var("HEARTH_DEFAULT_EMPTY_TEST");
    }

    #[test]
    fn env_var_default_containing_colons() {
        std::env::remove_var("HEARTH_COLON_DEFAULT_TEST");
        let input = "addr: ${HEARTH_COLON_DEFAULT_TEST:-host:8080}";
        let (result, warnings) = substitute_env_vars(input);
        assert_eq!(result, "addr: host:8080");
        assert!(warnings.is_empty());
    }

    #[test]
    fn env_var_with_empty_default() {
        std::env::remove_var("HEARTH_EMPTY_DEFAULT_TEST");
        let input = "val: ${HEARTH_EMPTY_DEFAULT_TEST:-}";
        let (result, warnings) = substitute_env_vars(input);
        assert_eq!(result, "val: ");
        assert!(
            warnings.is_empty(),
            "explicit empty default should not warn"
        );
    }

    #[test]
    fn dotenv_loads_key_value_pairs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dotenv = dir.path().join(".env");
        std::fs::write(
            &dotenv,
            "HEARTH_DENV_LOAD_A=hello\nHEARTH_DENV_LOAD_B=world\n",
        )
        .expect("write .env");
        std::env::remove_var("HEARTH_DENV_LOAD_A");
        std::env::remove_var("HEARTH_DENV_LOAD_B");

        load_dotenv(&dotenv).expect("load_dotenv");

        assert_eq!(std::env::var("HEARTH_DENV_LOAD_A").expect("var A"), "hello");
        assert_eq!(std::env::var("HEARTH_DENV_LOAD_B").expect("var B"), "world");
        std::env::remove_var("HEARTH_DENV_LOAD_A");
        std::env::remove_var("HEARTH_DENV_LOAD_B");
    }

    #[test]
    fn dotenv_does_not_override_existing_env() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dotenv = dir.path().join(".env");
        std::fs::write(&dotenv, "HEARTH_DENV_NO_OVERRIDE=from_file\n").expect("write .env");
        std::env::set_var("HEARTH_DENV_NO_OVERRIDE", "from_env");

        load_dotenv(&dotenv).expect("load_dotenv");

        assert_eq!(
            std::env::var("HEARTH_DENV_NO_OVERRIDE").expect("env var"),
            "from_env",
            "real env var must not be overwritten by .env"
        );
        std::env::remove_var("HEARTH_DENV_NO_OVERRIDE");
    }

    #[test]
    fn dotenv_skips_comments_and_blank_lines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dotenv = dir.path().join(".env");
        std::fs::write(
            &dotenv,
            "# This is a comment\n\nHEARTH_DENV_COMMENT_KEY=value\n# another comment\n",
        )
        .expect("write .env");
        std::env::remove_var("HEARTH_DENV_COMMENT_KEY");

        load_dotenv(&dotenv).expect("load_dotenv");

        assert_eq!(
            std::env::var("HEARTH_DENV_COMMENT_KEY").expect("env var"),
            "value"
        );
        std::env::remove_var("HEARTH_DENV_COMMENT_KEY");
    }

    #[test]
    fn dotenv_handles_double_quoted_values() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dotenv = dir.path().join(".env");
        std::fs::write(&dotenv, "HEARTH_DENV_DQ=\" hello world \"\n").expect("write .env");
        std::env::remove_var("HEARTH_DENV_DQ");

        load_dotenv(&dotenv).expect("load_dotenv");

        assert_eq!(
            std::env::var("HEARTH_DENV_DQ").expect("env var"),
            " hello world "
        );
        std::env::remove_var("HEARTH_DENV_DQ");
    }

    #[test]
    fn dotenv_handles_double_quoted_escapes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dotenv = dir.path().join(".env");
        std::fs::write(&dotenv, r#"HEARTH_DENV_ESC="line1\nline2\ttab""#).expect("write .env");
        std::env::remove_var("HEARTH_DENV_ESC");

        load_dotenv(&dotenv).expect("load_dotenv");

        assert_eq!(
            std::env::var("HEARTH_DENV_ESC").expect("var ESC"),
            "line1\nline2\ttab"
        );
        std::env::remove_var("HEARTH_DENV_ESC");
    }

    #[test]
    fn dotenv_handles_single_quoted_values() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dotenv = dir.path().join(".env");
        std::fs::write(&dotenv, "HEARTH_DENV_SQ='no\\escape'\n").expect("write .env");
        std::env::remove_var("HEARTH_DENV_SQ");

        load_dotenv(&dotenv).expect("load_dotenv");

        assert_eq!(
            std::env::var("HEARTH_DENV_SQ").expect("env var"),
            r"no\escape"
        );
        std::env::remove_var("HEARTH_DENV_SQ");
    }

    #[test]
    fn dotenv_handles_export_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dotenv = dir.path().join(".env");
        std::fs::write(&dotenv, "export HEARTH_DENV_EXPORT=exported\n").expect("write .env");
        std::env::remove_var("HEARTH_DENV_EXPORT");

        load_dotenv(&dotenv).expect("load_dotenv");

        assert_eq!(
            std::env::var("HEARTH_DENV_EXPORT").expect("env var"),
            "exported"
        );
        std::env::remove_var("HEARTH_DENV_EXPORT");
    }

    #[test]
    fn dotenv_strips_inline_comments_from_unquoted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dotenv = dir.path().join(".env");
        std::fs::write(&dotenv, "HEARTH_DENV_INLINE=myvalue # this is a comment\n")
            .expect("write .env");
        std::env::remove_var("HEARTH_DENV_INLINE");

        load_dotenv(&dotenv).expect("load_dotenv");

        assert_eq!(
            std::env::var("HEARTH_DENV_INLINE").expect("env var"),
            "myvalue"
        );
        std::env::remove_var("HEARTH_DENV_INLINE");
    }

    #[test]
    fn dotenv_missing_file_is_silently_ignored() {
        let result = load_dotenv(std::path::Path::new("/nonexistent/.env"));
        assert!(result.is_ok(), "missing .env must not be an error");
    }

    #[test]
    fn dotenv_malformed_line_returns_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dotenv = dir.path().join(".env");
        std::fs::write(&dotenv, "GOOD=value\nBAD_LINE_NO_EQUALS\n").expect("write .env");

        let err = load_dotenv(&dotenv).expect_err("malformed line should error");
        let display = format!("{err}");
        assert!(
            display.contains("line 2"),
            "should report line number, got: {display}"
        );
    }

    #[test]
    fn dotenv_empty_key_returns_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dotenv = dir.path().join(".env");
        std::fs::write(&dotenv, "=value\n").expect("write .env");

        let err = load_dotenv(&dotenv).expect_err("empty key should error");
        let display = format!("{err}");
        assert!(display.contains("key must not be empty"), "got: {display}");
    }
}

#[cfg(test)]
mod comment_substitution_tests {
    use super::*;

    #[test]
    fn a_variable_in_a_comment_is_neither_substituted_nor_warned_about() {
        std::env::remove_var("HEARTH_TEST_26_22_UNSET");
        let input =
            "server:\n  # port: ${HEARTH_TEST_26_22_UNSET}\n  bind_address: \"127.0.0.1\"\n";

        let (out, warnings) = substitute_env_vars(input);

        assert_eq!(out, input, "a comment must pass through byte for byte");
        assert!(
            warnings.is_empty(),
            "a commented-out variable is documentation, not configuration: {warnings:?}"
        );
    }

    #[test]
    fn a_variable_before_a_trailing_comment_still_substitutes() {
        std::env::set_var("HEARTH_TEST_26_22_SET", "8443");
        let (out, warnings) =
            substitute_env_vars("server:\n  port: ${HEARTH_TEST_26_22_SET}  # the TLS port\n");
        std::env::remove_var("HEARTH_TEST_26_22_SET");

        assert!(
            out.contains("port: 8443"),
            "the value before the comment must still be substituted; got: {out}"
        );
        assert!(out.contains("# the TLS port"), "the comment must survive");
        assert!(warnings.is_empty(), "no warnings expected: {warnings:?}");
    }

    #[test]
    fn a_hash_inside_a_quoted_value_does_not_open_a_comment() {
        std::env::set_var("HEARTH_TEST_26_22_QUOTED", "indigo");
        let (out, _) = substitute_env_vars(
            "theme:\n  accent: \"#ff0000 is not a comment\"\n  name: ${HEARTH_TEST_26_22_QUOTED}\n",
        );
        std::env::remove_var("HEARTH_TEST_26_22_QUOTED");

        assert!(
            out.contains("name: indigo"),
            "a '#' inside quotes must not stop substitution for the rest of the file; got: {out}"
        );
    }
}

#[cfg(test)]
mod safe_splice_tests {
    use super::*;

    fn parsed(var: &str, value: &str, input: &str) -> (serde_norway::Value, Vec<EnvVarWarning>) {
        std::env::set_var(var, value);
        let (out, warnings) = substitute_env_vars(input);
        std::env::remove_var(var);
        let parsed = serde_norway::from_str(&out)
            .unwrap_or_else(|e| panic!("substituted YAML must parse: {e}\n---\n{out}"));
        (parsed, warnings)
    }

    fn get<'a>(v: &'a serde_norway::Value, key: &str) -> &'a serde_norway::Value {
        v.get(key)
            .unwrap_or_else(|| panic!("missing key {key} in {v:?}"))
    }

    #[test]
    fn an_apostrophe_in_a_plain_scalar_does_not_hide_later_comments() {
        std::env::remove_var("HEARTH_OPS12_UNSET");
        let input = "branding:\n  product_name: Brad's\n  # secret: ${HEARTH_OPS12_UNSET}\n";
        let (out, warnings) = substitute_env_vars(input);
        assert_eq!(out, input);
        assert!(
            warnings.is_empty(),
            "the comment was substituted: {warnings:?}"
        );
    }

    #[test]
    fn a_hash_in_an_unquoted_value_is_kept() {
        let (v, warnings) = parsed(
            "HEARTH_OPS12_HASH",
            "abc #def",
            "password: ${HEARTH_OPS12_HASH}\n",
        );
        assert!(warnings.is_empty());
        assert_eq!(get(&v, "password").as_str(), Some("abc #def"));
    }

    #[test]
    fn a_newline_in_a_value_cannot_inject_a_key() {
        let (v, _) = parsed(
            "HEARTH_OPS12_NL",
            "x\nadmin: true",
            "password: ${HEARTH_OPS12_NL}\nother: 1\n",
        );
        assert_eq!(get(&v, "password").as_str(), Some("x\nadmin: true"));
        assert!(v.get("admin").is_none(), "a key was injected: {v:?}");
    }

    #[test]
    fn double_quoted_values_are_escaped() {
        let (v, warnings) = parsed(
            "HEARTH_OPS12_DQ",
            "a\"b\\c",
            "password: \"${HEARTH_OPS12_DQ}\"\n",
        );
        assert!(warnings.is_empty());
        assert_eq!(get(&v, "password").as_str(), Some("a\"b\\c"));
    }

    #[test]
    fn single_quoted_values_are_escaped() {
        let (v, warnings) = parsed(
            "HEARTH_OPS12_SQ",
            "it's",
            "password: '${HEARTH_OPS12_SQ}'\n",
        );
        assert!(warnings.is_empty());
        assert_eq!(get(&v, "password").as_str(), Some("it's"));
    }

    #[test]
    fn values_with_no_safe_spelling_are_refused() {
        std::env::set_var("HEARTH_OPS12_BAD", "a\nb");
        let (_, sq) = substitute_env_vars("password: '${HEARTH_OPS12_BAD}'\n");
        std::env::set_var("HEARTH_OPS12_BAD", "a #b");
        let (_, mid) = substitute_env_vars("url: https://${HEARTH_OPS12_BAD}/x\n");
        std::env::remove_var("HEARTH_OPS12_BAD");
        for warnings in [sq, mid] {
            assert!(
                warnings
                    .iter()
                    .any(|w| w.kind == EnvVarWarningKind::Unrepresentable),
                "expected an Unrepresentable warning, got {warnings:?}"
            );
        }
    }

    #[test]
    fn plain_safe_values_keep_their_yaml_type() {
        let (v, _) = parsed("HEARTH_OPS12_PORT", "8443", "port: ${HEARTH_OPS12_PORT}\n");
        assert_eq!(get(&v, "port").as_u64(), Some(8443));
    }

    #[test]
    fn block_scalar_content_is_text() {
        std::env::remove_var("HEARTH_OPS12_UNSET_BLOCK");
        let (v, warnings) = parsed(
            "HEARTH_OPS12_BLOCK",
            "it's #fine",
            "cert: |\n  'quoted-looking line\n  ${HEARTH_OPS12_BLOCK}\n# note: ${HEARTH_OPS12_UNSET_BLOCK}\nother: x\n",
        );
        assert!(
            warnings.is_empty(),
            "the comment after the block was substituted: {warnings:?}"
        );
        assert_eq!(
            get(&v, "cert").as_str(),
            Some("'quoted-looking line\nit's #fine\n")
        );
        assert_eq!(get(&v, "other").as_str(), Some("x"));
    }

    #[test]
    fn a_comma_in_a_flow_sequence_value_stays_one_element() {
        let (v, _) = parsed(
            "HEARTH_OPS12_FLOW",
            "x,y",
            "list: [${HEARTH_OPS12_FLOW}, b]\n",
        );
        let list = get(&v, "list").as_sequence().expect("sequence");
        assert_eq!(list.len(), 2, "got {list:?}");
        assert_eq!(list[0].as_str(), Some("x,y"));
    }
    #[test]
    fn a_value_arrives_unchanged_or_is_refused() {
        const VALUES: [&str; 32] = [
            "plain", "a: b", "a #b", "a:", ":a", "a,b", "a]", "a}", "[a", "]a", "{a", "}a", "- a",
            "-", "-a", "#a", "&a", "*a", "!a", "|", "|a", ">a", "?a", "? a", "'a'", "\"a\"", "%a",
            "@a", "`a", " a", "a ", "C:\\a",
        ];
        const CONTROL: [&str; 3] = ["a\nj: b", "a\tb", "a\u{1}b"];
        let mut wrong = Vec::new();
        let whole = [
            "k: ${V}",
            "k: ${V} # note",
            "k: ${V}\t\nj: 1",
            "# it's\nk: ${V}",
            "j: 'it''s'\nk: ${V}",
            "j: \"\\\"\"\nk: ${V}",
            "j: [a, {b: c}]\nk: ${V}",
            "j: |\n  [\nk: ${V}",
            "j: a|b\nk: ${V}",
            "k: \"${V}\"",
            "j: [z, ${V}]",
            "j: [${V}, z]",
            "j: ['z',${V}]",
            "j: [[z], ${V}]",
            "j: {k: ${V}}",
            "j: {z: 1, k: ${V} }",
            "- ${V}",
            "- - ${V}",
        ];
        let part = ["k: x${V}", "j: [x${V}, z]", "j: {k: x${V}}"];
        let after_space = ["k: x ${V}", "j: [x ${V}, z]", "j: {k: x ${V}}"];
        let after_nothing = ["k: ${E:-}${V}", "j: [${E:-}${V}, z]"];
        let cases = whole.map(|text| (text, "", false)).into_iter();
        let cases = cases.chain(part.map(|text| (text, "x", true)));
        let cases = cases.chain(after_space.map(|text| (text, "x ", true)));
        let cases = cases.chain(after_nothing.map(|text| (text, "", false)));
        let after_block = [
            "- j: |\n    a\n  k: ${V}",
            "- - \"j\": |\n      a\n    k: ${V}",
            "- j: |\r\n\r\n    a\r\n  k: ${V}",
            "- |\n a\n- ${V}",
            "- - |\n    a\n  - ${V}",
            "- ${K:-j}: |\n    a\n  k: ${V}",
            "j: \"a \\\n  \"\nk: ${V}",
            "j: \"a \\\r\n  \"\r\nk: ${V}",
        ];
        let cases = cases.chain(after_block.map(|text| (text, "", false)));
        let cases = cases.chain([("k: '${V}'", "", true)]);
        for (text, before, may_refuse) in cases {
            for value in VALUES.into_iter().chain(CONTROL) {
                let (yaml, warnings) =
                    substitute_with(text, |name| (name == "V").then(|| value.to_string()));
                if let [warning] = warnings.as_slice() {
                    if !may_refuse {
                        wrong.push(format!("{text:?} refuses {value:?}"));
                    }
                    assert_eq!(warning.kind, EnvVarWarningKind::Unrepresentable);
                    continue;
                }
                let tree = serde_norway::from_str::<serde_norway::Value>(&yaml);
                let same = text.replace("${E:-}", "").replace("${K:-j}", "j");
                let same = same.replace("${V}", "PLACE");
                let same = serde_norway::from_str(&same).expect("YAML");
                let expected = replaced(same, &format!("{before}{value}"));
                if tree.as_ref().ok() != Some(&expected) {
                    wrong.push(format!("{text:?} with {value:?}: {yaml:?} is {tree:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        for text in ["k: x${V}", "k: '${V}'"] {
            let (_, warnings) = substitute_with(text, |_| Some("plain".to_string()));
            assert!(warnings.is_empty(), "{text:?}");
        }
    }

    #[test]
    fn a_value_in_a_block_scalar_stays_text() {
        for text in [
            "j: |\n  ${V}\n",
            "- j: |\n    a\n    ${V}\n",
            "- |\n ${V}\n",
            "j: |\n${E:-}  ${V}\n",
            "j: |\r\n  a\r\n\r\n  ${V}\r\n",
        ] {
            for value in ["[a", "'a'", "a #b", "#a", "a: b"] {
                let (yaml, warnings) =
                    substitute_with(text, |name| (name == "V").then(|| value.to_string()));
                assert!(warnings.is_empty(), "{text:?} refuses {value:?}");
                let same = text.replace("${E:-}", "").replace("${V}", value);
                assert_eq!(yaml, same);
            }
        }
    }

    fn replaced(tree: serde_norway::Value, with: &str) -> serde_norway::Value {
        use serde_norway::Value;
        match tree {
            Value::String(text) if text.contains("PLACE") => Value::String(with.to_string()),
            Value::Sequence(items) => items.into_iter().map(|v| replaced(v, with)).collect(),
            Value::Mapping(map) => {
                let pairs = map.into_iter().map(|(k, v)| (k, replaced(v, with)));
                Value::Mapping(pairs.collect())
            }
            other => other,
        }
    }
}
