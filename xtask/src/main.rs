mod comments;

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const ENFORCED_PATHS: &str = "structure/comments.paths";

const USAGE: &str = "usage:
  cargo run -q -p xtask -- comments check
  cargo run -q -p xtask -- comments strip <path>...";

const GUIDANCE: &str =
    "Hearth bans comments, doc comments included (https://github.com/hearth-auth/hearth/issues/1017).
Delete each comment above. If the code is unclear without it, make the code clear:
rename, extract a function, add a type, or add a test.
Do not move the text into a #[doc] attribute, a string, or a log message.
A comment may stay only if it is a plain comment (// or /* */) that starts with
  - SAFETY: (before unsafe), or
  - INVARIANT: (before an allowed unwrap).
To delete every banned comment under a path:
  cargo run -q -p xtask -- comments strip <path>
strip does not remove #[doc = ...] attributes. Delete them by hand.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["comments", "check"] => check_comments(),
        ["comments", "strip", paths @ ..] if !paths.is_empty() => strip_comments(paths),
        _ => Err(USAGE.to_owned()),
    };
    match result {
        Ok(code) => code,
        Err(message) => {
            writeln!(io::stderr(), "{message}").ok();
            ExitCode::from(2)
        }
    }
}

fn check_comments() -> Result<ExitCode, String> {
    let root = repo_root()?;
    let enforced = fs::read_to_string(root.join(ENFORCED_PATHS))
        .map_err(|error| format!("{ENFORCED_PATHS}: {error}"))?;
    let paths: Vec<&str> = enforced
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let mut out = io::stdout().lock();
    let mut count = 0;
    for file in rust_files(&root, &paths)? {
        let source = read(&root, &file)?;
        for finding in comments::check(&source) {
            count += 1;
            writeln!(out, "{file}:{}: {}", finding.line, finding.text)
                .map_err(|e| e.to_string())?;
        }
    }
    if count == 0 {
        return Ok(ExitCode::SUCCESS);
    }
    writeln!(
        out,
        "\n{count} banned comment(s) in the paths listed in {ENFORCED_PATHS}.\n\n{GUIDANCE}"
    )
    .map_err(|e| e.to_string())?;
    Ok(ExitCode::FAILURE)
}

fn strip_comments(paths: &[&str]) -> Result<ExitCode, String> {
    let root = repo_root()?;
    let mut changed = 0;
    for file in rust_files(&root, paths)? {
        let source = read(&root, &file)?;
        let stripped = comments::strip(&source);
        if stripped != source {
            fs::write(root.join(&file), stripped).map_err(|error| format!("{file}: {error}"))?;
            changed += 1;
        }
    }
    writeln!(
        io::stdout(),
        "{changed} file(s) changed. Run cargo fmt next."
    )
    .map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

fn repo_root() -> Result<PathBuf, String> {
    let output = git(Path::new("."), &["rev-parse", "--show-toplevel"])?;
    Ok(PathBuf::from(output.trim()))
}

fn rust_files(root: &Path, paths: &[&str]) -> Result<Vec<String>, String> {
    let mut args = vec!["ls-files", "-z", "--"];
    args.extend_from_slice(paths);
    let output = git(root, &args)?;
    Ok(output
        .split('\0')
        .filter(|file| {
            Path::new(file)
                .extension()
                .is_some_and(|extension| extension == "rs")
        })
        .map(str::to_owned)
        .collect())
}

fn read(root: &Path, file: &str) -> Result<String, String> {
    fs::read_to_string(root.join(file)).map_err(|error| format!("{file}: {error}"))
}

fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .map_err(|error| format!("git: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|error| format!("git output: {error}"))
}
