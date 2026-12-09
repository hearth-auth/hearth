use std::ops::Range;

use ra_ap_rustc_lexer::{tokenize, FrontmatterAllowed, TokenKind};

pub struct Finding {
    pub line: usize,
    pub text: String,
}

struct Comment {
    span: Range<usize>,
    alone: bool,
    is_line: bool,
}

pub fn check(source: &str) -> Vec<Finding> {
    let comments = comments(source);
    banned_runs(source, &comments)
        .map(|run| {
            let first = &comments[run.start].span;
            Finding {
                line: source[..first.start].matches('\n').count() + 1,
                text: source[first.clone()]
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_owned(),
            }
        })
        .collect()
}

pub fn strip(source: &str) -> String {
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

fn comments(source: &str) -> Vec<Comment> {
    let mut found = Vec::new();
    let mut offset = 0;
    for token in tokenize(source, FrontmatterAllowed::No) {
        let span = offset..offset + token.len as usize;
        offset = span.end;
        let is_line = matches!(token.kind, TokenKind::LineComment { doc_style: None });
        let block_comment = matches!(
            token.kind,
            TokenKind::BlockComment {
                doc_style: None,
                ..
            }
        );
        if is_line || block_comment {
            let alone = source[line_start(source, span.start)..span.start]
                .trim()
                .is_empty()
                && source[span.end..line_end(source, span.end)]
                    .trim()
                    .is_empty();
            found.push(Comment {
                span,
                alone,
                is_line,
            });
        }
    }
    found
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
        && previous.alone
        && next.alone
        && gap.trim().is_empty()
        && gap.matches('\n').count() == 1
}

fn allowed(source: &str, run: &[Comment]) -> bool {
    let first = source[run[0].span.clone()]
        .trim_start_matches('/')
        .trim_start_matches('*')
        .trim_start();
    first.starts_with("SAFETY:")
        || first.starts_with("INVARIANT:")
        || run
            .iter()
            .any(|comment| cites(&source[comment.span.clone()]))
}

fn cites(text: &str) -> bool {
    text.contains("https://")
        || text.contains("http://")
        || cites_rfc(text)
        || cites_upstream_issue(text)
}

fn cites_rfc(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.match_indices("rfc").any(|(index, _)| {
        let standalone = lower[..index]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        let after = &lower[index + 3..];
        let number = after.strip_prefix(' ').unwrap_or(after);
        let digits = number.bytes().take_while(u8::is_ascii_digit).count();
        let ends = number[digits..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        standalone && (3..=5).contains(&digits) && ends
    })
}

fn cites_upstream_issue(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.match_indices('#').any(|(hash, _)| {
        let numbered = bytes.get(hash + 1).is_some_and(u8::is_ascii_digit);
        let repo = name_length_before(bytes, hash);
        let owner = hash
            .checked_sub(repo + 1)
            .filter(|&slash| repo > 0 && bytes[slash] == b'/')
            .map_or(0, |slash| name_length_before(bytes, slash));
        numbered && owner > 0
    })
}

fn name_length_before(bytes: &[u8], end: usize) -> usize {
    bytes[..end]
        .iter()
        .rev()
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
        .count()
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
    fn ignores_doc_comments() {
        let source = "//! crate\n/// item\nfn a() {}\n/** item */\nfn b() {}\n/*! inner */\n";
        assert_eq!(lines(source), NONE);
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
    fn allows_a_comment_that_cites_an_outside_source() {
        let source = "// The spec requires a 200 here.\n// RFC 7009 section 2.2\nfn a() {}\n\
                      // rfc6749 4.1.2\nfn b() {}\n\
                      // https://github.com/x/y/issues/3\nfn c() {}\n\
                      // upstream bug crossbeam-rs/crossbeam#1217\nfn d() {}\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn does_not_accept_a_bare_issue_number_or_a_short_rfc_number_as_a_citation() {
        let source = "// see #445\nfn a() {}\n// RFC 12\nfn b() {}\n// MyRFC 7009x\nfn c() {}\n";
        assert_eq!(lines(source), vec![1, 3, 5]);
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
    fn strip_keeps_allowed_comments_and_doc_comments() {
        let source = "/// doc\n// SAFETY: ok\nunsafe { f() };\n// RFC 6749 says so\nfn a() {}\n";
        assert_eq!(strip(source), source);
    }

    #[test]
    fn strip_leaves_nothing_for_check_and_a_second_strip_changes_nothing() {
        let source = "// a\nfn a() { // b\n    /* c */ let x = 1; /* d */\n}\n//// e\n";
        let stripped = strip(source);
        assert_eq!(stripped, "fn a() {\n    let x = 1;\n}\n");
        assert_eq!(lines(&stripped), NONE);
        assert_eq!(strip(&stripped), stripped);
    }
}
