use ra_ap_rustc_lexer::TokenKind;

use crate::spawns::{self, Scan};

pub const HELPERS: &str = "src/core/locks.rs";

const CALLS: [&str; 6] = ["lock", "try_lock", "read", "try_read", "write", "try_write"];

const STREAMS: [&str; 3] = ["stdin", "stdout", "stderr"];

pub fn scan(source: &str) -> Scan {
    spawns::scan_with(source, bare_lock_at)
}

fn bare_lock_at(tokens: &[(TokenKind, &str)], index: usize) -> Option<(String, usize)> {
    let is = |at: usize, wanted: TokenKind| tokens.get(at).is_some_and(|(kind, _)| *kind == wanted);
    let (kind, name) = tokens.get(index)?;
    let called = *kind == TokenKind::Ident
        && CALLS.contains(name)
        && index > 0
        && is(index - 1, TokenKind::Dot)
        && is(index + 1, TokenKind::OpenParen)
        && is(index + 2, TokenKind::CloseParen);
    if !called {
        return None;
    }
    let awaited = is(index + 3, TokenKind::Dot)
        && tokens
            .get(index + 4)
            .is_some_and(|(_, text)| *text == "await");
    let stream = tokens[..index - 1]
        .iter()
        .rev()
        .find(|(kind, _)| *kind != TokenKind::OpenParen && *kind != TokenKind::CloseParen)
        .is_some_and(|(_, text)| STREAMS.contains(text));
    (!awaited && !stream).then(|| (format!(".{name}()"), index + 3))
}

#[cfg(test)]
mod tests {
    use super::scan;

    fn forms(source: &str) -> Vec<String> {
        scan(source).findings.into_iter().map(|f| f.form).collect()
    }

    #[test]
    fn a_bare_lock_is_found_however_its_poison_is_handled() {
        for call in [
            "self.map.lock().expect(\"x\");",
            "if let Ok(guard) = self.map.lock() {}",
            "self\n.map\n.lock()\n.unwrap_or_else(PoisonError::into_inner);",
            "self.map.try_lock().ok();",
            "self.cell.read().ok();",
            "self.cell.write().ok();",
        ] {
            assert_eq!(forms(&format!("fn a() {{ {call} }}")).len(), 1, "{call}");
        }
    }

    #[test]
    fn helpers_async_locks_streams_and_tests_are_not_found() {
        let source = "fn a() {\n\
                      self.map.lock_unpoisoned();\n\
                      self.log.lock_or_refuse()?;\n\
                      self.tokio.lock().await;\n\
                      let out = std::io::stdout().lock();\n\
                      stderr.lock();\n\
                      file.read(&mut buffer);\n\
                      }\n\
                      #[cfg(test)]\nmod tests { fn b() { m.lock().unwrap(); } }\n";
        assert_eq!(forms(source), Vec::<String>::new());
    }
}
