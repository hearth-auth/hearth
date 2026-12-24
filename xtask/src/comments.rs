use std::ops::Range;

use ra_ap_rustc_lexer::{tokenize, DocStyle, FrontmatterAllowed, TokenKind};

pub struct Finding {
    pub line: usize,
    pub text: String,
}

struct Comment {
    span: Range<usize>,
    alone: bool,
    is_line: bool,
    doc_style: Option<DocStyle>,
}

pub fn check(source: &str) -> Vec<Finding> {
    if generated(source) {
        return Vec::new();
    }
    let comments = comments(source);
    let mut starts: Vec<usize> = banned_runs(source, &comments)
        .map(|run| comments[run.start].span.start)
        .chain(doc_attributes(source))
        .collect();
    starts.sort_unstable();
    starts
        .into_iter()
        .map(|start| Finding {
            line: source[..start].matches('\n').count() + 1,
            text: source[line_start(source, start)..line_end(source, start)]
                .trim()
                .to_owned(),
        })
        .collect()
}

pub fn strip(source: &str) -> String {
    if generated(source) {
        return source.to_owned();
    }
    let comments = comments(source);
    let mut removals: Vec<Range<usize>> = banned_runs(source, &comments)
        .flat_map(|run| comments[run].iter().map(|comment| removal(source, comment)))
        .collect();
    removals.sort_by_key(|range| range.start);
    let mut merged: Vec<Range<usize>> = Vec::new();
    for range in removals {
        match merged.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }
    let mut stripped = source.to_owned();
    for range in merged.into_iter().rev() {
        stripped.replace_range(range, "");
    }
    stripped
}

pub fn generated(source: &str) -> bool {
    source
        .lines()
        .next()
        .is_some_and(|first| first.starts_with("//") && first.contains("@generated"))
}

pub fn tokens(source: &str) -> impl Iterator<Item = (TokenKind, Range<usize>)> + '_ {
    let mut offset = 0;
    tokenize(source, FrontmatterAllowed::No).map(move |token| {
        let span = offset..offset + token.len as usize;
        offset = span.end;
        (token.kind, span)
    })
}

fn comments(source: &str) -> Vec<Comment> {
    tokens(source)
        .filter_map(|(kind, span)| {
            let (is_line, doc_style) = match kind {
                TokenKind::LineComment { doc_style } => (true, doc_style),
                TokenKind::BlockComment { doc_style, .. } => (false, doc_style),
                _ => return None,
            };
            let alone = source[line_start(source, span.start)..span.start]
                .trim()
                .is_empty()
                && source[span.end..line_end(source, span.end)]
                    .trim()
                    .is_empty();
            Some(Comment {
                span,
                alone,
                is_line,
                doc_style,
            })
        })
        .collect()
}

fn doc_attributes(source: &str) -> Vec<usize> {
    let code: Vec<(TokenKind, Range<usize>)> = tokens(source)
        .filter(|(kind, _)| {
            !matches!(
                kind,
                TokenKind::Whitespace
                    | TokenKind::LineComment { .. }
                    | TokenKind::BlockComment { .. }
            )
        })
        .collect();
    let mut found = Vec::new();
    let mut depth = 0usize;
    for (index, (kind, span)) in code.iter().enumerate() {
        match kind {
            TokenKind::OpenBracket if depth > 0 || opens_attribute(&code, index) => depth += 1,
            TokenKind::CloseBracket if depth > 0 => depth -= 1,
            TokenKind::Ident
                if depth > 0
                    && &source[span.clone()] == "doc"
                    && matches!(code.get(index + 1), Some((TokenKind::Eq, _))) =>
            {
                found.push(span.start);
            }
            _ => {}
        }
    }
    found
}

fn opens_attribute(code: &[(TokenKind, Range<usize>)], bracket: usize) -> bool {
    let before = |back: usize| bracket.checked_sub(back).map(|index| code[index].0);
    match before(1) {
        Some(TokenKind::Pound) => true,
        Some(TokenKind::Bang) => before(2) == Some(TokenKind::Pound),
        _ => false,
    }
}

fn banned_runs<'a>(
    source: &'a str,
    comments: &'a [Comment],
) -> impl Iterator<Item = Range<usize>> + 'a {
    let mut runs: Vec<Range<usize>> = Vec::new();
    for index in 0..comments.len() {
        let joins = index > 0 && continues(source, &comments[index - 1], &comments[index]);
        match runs.last_mut() {
            Some(run) if joins => run.end = index + 1,
            _ => runs.push(index..index + 1),
        }
    }
    runs.into_iter()
        .filter(move |run| !allowed(source, &comments[run.clone()]))
}

fn continues(source: &str, previous: &Comment, next: &Comment) -> bool {
    let gap = &source[previous.span.end..next.span.start];
    previous.is_line
        && next.is_line
        && previous.doc_style == next.doc_style
        && previous.alone
        && next.alone
        && gap.trim().is_empty()
        && gap.matches('\n').count() == 1
}

fn allowed(source: &str, run: &[Comment]) -> bool {
    let (Some(first), Some(last)) = (run.first(), run.last()) else {
        return false;
    };
    let text = source[first.span.clone()]
        .trim_start_matches('/')
        .trim_start_matches('*')
        .trim_start();
    let describes: fn(&str) -> bool = if text.starts_with("SAFETY:") {
        |word| word == "unsafe"
    } else if text.starts_with("INVARIANT:") {
        panics_or_locks
    } else {
        return false;
    };
    let code = if last.alone {
        next_statement(source, last.span.end)
    } else {
        line_start(source, last.span.start)..line_end(source, last.span.end)
    };
    if first.doc_style.is_some() {
        return false;
    }
    let orders = text.starts_with("INVARIANT:") && is_atomic(&source[code.clone()]);
    orders
        || tokens(source)
            .filter(|(kind, span)| *kind == TokenKind::Ident && code.contains(&span.start))
            .any(|(_, span)| describes(&source[span]))
}

fn panics_or_locks(word: &str) -> bool {
    let panics = ["unwrap", "expect", "unreachable", "panic", "assert"];
    panics.iter().any(|name| word.starts_with(name))
        || word.contains("Mutex")
        || word.contains("Lock")
        || word.split('_').any(|part| part == "lock")
}

fn is_atomic(code: &str) -> bool {
    let calls = [".load(", ".load_full(", ".store(", ".swap("];
    calls.iter().any(|call| code.contains(call))
        || code.contains(".fetch_")
        || code.contains(".compare_exchange")
}

fn next_statement(source: &str, from: usize) -> Range<usize> {
    let mut depth = 0usize;
    for (kind, span) in tokens(source).filter(|(_, span)| span.start >= from) {
        match kind {
            TokenKind::OpenParen | TokenKind::OpenBracket => depth += 1,
            TokenKind::CloseParen | TokenKind::CloseBracket if depth > 0 => depth -= 1,
            TokenKind::Semi | TokenKind::Comma | TokenKind::OpenBrace | TokenKind::CloseBrace
                if depth == 0 =>
            {
                return from..span.start;
            }
            _ => {}
        }
    }
    from..source.len()
}

fn removal(source: &str, comment: &Comment) -> Range<usize> {
    let span = &comment.span;
    let start = line_start(source, span.start);
    if comment.alone {
        let end = line_end(source, span.end);
        return start..(end + 1).min(source.len());
    }
    let before = &source[start..span.start];
    if before.trim().is_empty() {
        let after = &source[span.end..];
        span.start..span.end + after.len() - after.trim_start_matches([' ', '\t']).len()
    } else {
        span.start - (before.len() - before.trim_end_matches([' ', '\t']).len())..span.end
    }
}

fn line_start(source: &str, offset: usize) -> usize {
    source[..offset].rfind('\n').map_or(0, |index| index + 1)
}

fn line_end(source: &str, offset: usize) -> usize {
    source[offset..]
        .find('\n')
        .map_or(source.len(), |index| offset + index)
}

#[cfg(test)]
mod tests {
    use super::{check, strip};

    fn lines(source: &str) -> Vec<usize> {
        check(source).iter().map(|finding| finding.line).collect()
    }

    const NONE: Vec<usize> = Vec::new();

    const GENERATED: &str =
        "// This file is @generated by prost-build.\n/// A request.\npub struct A;\n";

    #[test]
    fn skips_a_file_whose_first_line_marks_it_generated() {
        assert_eq!(lines(GENERATED), NONE);
    }

    #[test]
    fn strip_leaves_a_generated_file_unchanged() {
        assert_eq!(strip(GENERATED), GENERATED);
    }

    #[test]
    fn flags_a_generated_marker_after_the_first_line() {
        assert_eq!(lines("fn a() {}\n// @generated\n"), vec![2]);
    }

    #[test]
    fn flags_a_comment_on_its_own_line() {
        assert_eq!(lines("fn a() {}\n// note\nfn b() {}\n"), vec![2]);
    }

    #[test]
    fn flags_a_comment_after_code() {
        assert_eq!(lines("let a = 1; // note\n"), vec![1]);
    }

    #[test]
    fn flags_a_nested_block_comment_once() {
        assert_eq!(lines("let a = /* x /* y */ z */ 1;\n"), vec![1]);
    }

    #[test]
    fn flags_four_slashes_because_rust_does_not_read_them_as_doc() {
        assert_eq!(lines("//// not a doc\nfn a() {}\n"), vec![1]);
    }

    #[test]
    fn reports_a_run_of_comment_lines_once_at_its_first_line() {
        assert_eq!(lines("fn a() {}\n// one\n// two\nfn b() {}\n"), vec![2]);
    }

    #[test]
    fn reports_the_first_line_of_the_comment_as_text() {
        let findings = check("// one\n// two\nfn a() {}\n");
        assert_eq!(findings[0].text, "// one");
    }

    #[test]
    fn flags_every_kind_of_doc_comment() {
        let source = "//! crate\n/// item\nfn a() {}\n/** item */\nfn b() {}\n/*! inner */\n";
        assert_eq!(lines(source), vec![1, 2, 4, 6]);
    }

    #[test]
    fn reports_a_run_of_doc_comment_lines_once() {
        assert_eq!(lines("/// one\n/// two\nfn a() {}\n"), vec![1]);
    }

    #[test]
    fn flags_a_doc_attribute_but_not_a_doc_flag() {
        let source = "#[doc = \"x\"]\nfn a() {}\n#![doc = include_str!(\"r.md\")]\n\
                      #[doc(hidden)]\nfn b() {}\n#[cfg_attr(test, doc = \"y\")]\nfn c() {}\n\
                      let doc = 1;\nlet v = x[doc];\n";
        assert_eq!(lines(source), vec![1, 3, 6]);
    }

    #[test]
    fn reports_the_whole_line_of_a_doc_attribute_as_text() {
        let findings = check("    #[doc = \"x\"]\nfn a() {}\n");
        assert_eq!(findings[0].text, "#[doc = \"x\"]");
    }

    #[test]
    fn ignores_comment_markers_inside_literals() {
        let source = "let u = \"https://x\";\nlet r = r#\"// x\"#;\nlet b = b\"/* x */\";\n\
                      let c = '/';\nfn f<'a>(x: &'a str) {}\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn allows_safety_and_invariant_comments_with_continuation_lines() {
        let source = "// SAFETY: the pointer is valid\n// for the whole call.\nunsafe { f() };\n\
                      // INVARIANT: never empty\nlet x = v.first().unwrap();\n\
                      let y = unsafe { g() }; /* SAFETY: g has no preconditions */\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn allows_an_invariant_comment_on_a_lock() {
        let source = "struct S {\n    // INVARIANT: released before I/O\n    a: Mutex<()>,\n    \
                      // INVARIANT: per user\n    b: advisory_lock::AdvisoryLockMap,\n}\n\
                      // INVARIANT: no await here\nlet guard = map.write_lock();\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn allows_an_invariant_comment_on_an_atomic_step() {
        let source = "// INVARIANT: loaded before the other map\nlet active = self.data.load();\n\
                      // INVARIANT: in place, never inserted again\nentry.value().store(value);\n";
        assert_eq!(lines(source), NONE);
        let field = "// INVARIANT: a free note\nlet store = self.store.clone();\n";
        assert_eq!(lines(field), vec![1]);
    }

    #[test]
    fn flags_a_safety_comment_that_is_not_next_to_unsafe() {
        let source = "// SAFETY: a free note\nfn a() {}\n\
                      // SAFETY: the length is checked\nlet x = v.first().unwrap();\n\
                      // SAFETY: too far away\nlet y = 1;\nunsafe { f() };\n";
        assert_eq!(lines(source), vec![1, 3, 5]);
    }

    #[test]
    fn flags_an_invariant_comment_that_is_not_next_to_a_panic_or_a_lock() {
        let source = "// INVARIANT: a free note\nfn a() {}\n\
                      struct S {\n    // INVARIANT: blocked\n    blocked: u8,\n    m: Mutex<()>,\n}\n\
                      let y = 1; // INVARIANT: a note after code\n\
                      // INVARIANT: at the end\n";
        assert_eq!(lines(source), vec![1, 4, 8, 9]);
    }

    #[test]
    fn flags_a_run_whose_first_line_is_not_the_safety_marker() {
        assert_eq!(
            lines("// we checked this\n// SAFETY: valid\nunsafe { f() };\n"),
            vec![1]
        );
    }

    #[test]
    fn flags_a_lowercase_safety_marker() {
        assert_eq!(lines("// safety: valid\nunsafe { f() };\n"), vec![1]);
    }

    #[test]
    fn flags_a_safety_or_invariant_marker_in_a_doc_comment() {
        let source = "/// SAFETY: valid\nunsafe fn f() {}\n//! INVARIANT: set\n";
        assert_eq!(lines(source), vec![1, 3]);
    }

    #[test]
    fn does_not_join_a_doc_comment_and_a_safety_comment_into_one_run() {
        assert_eq!(lines("/// doc\n// SAFETY: ok\nunsafe { f() };\n"), vec![1]);
    }

    #[test]
    fn flags_a_comment_that_cites_an_outside_source() {
        let source = "// The spec requires a 200 here.\n// RFC 7009 section 2.2\nfn a() {}\n\
                      // rfc6749 4.1.2\nfn b() {}\n\
                      // https://github.com/x/y/issues/3\nfn c() {}\n\
                      // upstream bug crossbeam-rs/crossbeam#1217\nfn d() {}\n";
        assert_eq!(lines(source), vec![1, 4, 6, 8]);
    }

    #[test]
    fn strip_removes_comment_lines_with_their_line_breaks() {
        assert_eq!(
            strip("fn a() {}\n    // note\n    // more\nfn b() {}\n"),
            "fn a() {}\nfn b() {}\n"
        );
    }

    #[test]
    fn strip_removes_a_trailing_comment_and_the_space_before_it() {
        assert_eq!(
            strip("let a = 1; // note\nlet b = 2;\n"),
            "let a = 1;\nlet b = 2;\n"
        );
    }

    #[test]
    fn strip_removes_a_leading_block_comment_and_the_space_after_it() {
        assert_eq!(strip("    /* c */ let x = 1;\n"), "    let x = 1;\n");
    }

    #[test]
    fn strip_removes_a_multi_line_block_comment_with_its_lines() {
        assert_eq!(
            strip("fn a() {}\n/*\n x\n*/\nfn b() {}\n"),
            "fn a() {}\nfn b() {}\n"
        );
    }

    #[test]
    fn strip_removes_a_comment_on_the_last_line_without_a_line_break() {
        assert_eq!(strip("fn a() {}\n// end"), "fn a() {}\n");
    }

    #[test]
    fn strip_keeps_all_code_when_two_block_comments_touch() {
        assert_eq!(strip("/* a */ /* b */ f();\n").trim_start(), "f();\n");
    }

    #[test]
    fn strip_removes_doc_comments() {
        assert_eq!(
            strip("//! m\n/// a\nfn a() {}\n/** b */\nfn b() {}\n"),
            "fn a() {}\nfn b() {}\n"
        );
    }

    #[test]
    fn strip_keeps_only_safety_and_invariant_comments() {
        let source = "/// doc\n// SAFETY: ok\nunsafe { f() };\n// RFC 6749 says so\nfn a() {}\n\
                      // INVARIANT: set\nx.unwrap();\n";
        assert_eq!(
            strip(source),
            "// SAFETY: ok\nunsafe { f() };\nfn a() {}\n// INVARIANT: set\nx.unwrap();\n"
        );
    }

    #[test]
    fn strip_leaves_nothing_for_check_and_a_second_strip_changes_nothing() {
        let source =
            "//! m\n// a\nfn a() { // b\n    /* c */ let x = 1; /* d */\n}\n//// e\n/// f\n";
        let stripped = strip(source);
        assert_eq!(stripped, "fn a() {\n    let x = 1;\n}\n");
        assert_eq!(lines(&stripped), NONE);
        assert_eq!(strip(&stripped), stripped);
    }
}
