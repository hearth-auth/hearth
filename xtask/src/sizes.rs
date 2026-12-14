pub const CAP: usize = 1_500;
pub const BASELINE: &str = "structure/file-size.baseline";

use std::collections::BTreeMap;

const SPLIT: &str = "split it by topic into sibling files";

struct Entry {
    number: usize,
    ceiling: usize,
}

pub fn check(files: &[(String, usize)], baseline: &str) -> Vec<String> {
    let (entries, mut problems) = parse_baseline(baseline);
    let counts: BTreeMap<&str, usize> = files
        .iter()
        .map(|(file, lines)| (file.as_str(), *lines))
        .collect();
    let mut listed: Vec<(&str, &Entry)> = entries
        .iter()
        .map(|(file, entry)| (file.as_str(), entry))
        .collect();
    listed.sort_by_key(|(_, entry)| entry.number);
    for (file, entry) in listed {
        let number = entry.number;
        match counts.get(file) {
            None => problems.push(format!(
                "{BASELINE}:{number}: {file} names no tracked Rust file under src/; \
                 delete the line"
            )),
            Some(&lines) if lines <= CAP => problems.push(format!(
                "{BASELINE}:{number}: {file} has {lines} lines, at or under the cap of {CAP}; \
                 delete the line"
            )),
            Some(_) => {}
        }
    }
    for (file, &lines) in &counts {
        match entries.get(*file) {
            None if lines > CAP => problems.push(format!(
                "{file}: {lines} lines, over the cap of {CAP} lines; {SPLIT}"
            )),
            Some(entry) if lines > entry.ceiling => problems.push(format!(
                "{file}: {lines} lines, over its ceiling of {} lines in {BASELINE}:{}; {SPLIT}",
                entry.ceiling, entry.number
            )),
            _ => {}
        }
    }
    problems
}

fn parse_baseline(text: &str) -> (BTreeMap<String, Entry>, Vec<String>) {
    let mut entries = BTreeMap::new();
    let mut problems = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let parsed = match fields.as_slice() {
            [file, ceiling] => ceiling
                .parse::<usize>()
                .ok()
                .map(|ceiling| (*file, ceiling)),
            _ => None,
        };
        let Some((file, ceiling)) = parsed else {
            problems.push(format!(
                "{BASELINE}:{number}: expected `<path> <ceiling>`, found `{line}`"
            ));
            continue;
        };
        if entries.contains_key(file) {
            problems.push(format!("{BASELINE}:{number}: {file} is listed twice"));
            continue;
        }
        entries.insert(file.to_owned(), Entry { number, ceiling });
    }
    (entries, problems)
}

#[cfg(test)]
mod tests {
    use super::check;

    fn files(entries: &[(&str, usize)]) -> Vec<(String, usize)> {
        entries
            .iter()
            .map(|(file, lines)| ((*file).to_owned(), *lines))
            .collect()
    }

    #[test]
    fn passes_files_at_or_under_the_cap() {
        let problems = check(&files(&[("src/a.rs", 1_500), ("src/b.rs", 3)]), "");
        assert_eq!(problems, Vec::<String>::new());
    }

    #[test]
    fn flags_an_unlisted_file_over_the_cap() {
        let problems = check(&files(&[("src/a.rs", 1_501)]), "");
        assert_eq!(
            problems,
            vec![
                "src/a.rs: 1501 lines, over the cap of 1500 lines; split it by topic into \
                 sibling files"
                    .to_owned()
            ]
        );
    }

    #[test]
    fn passes_a_listed_file_at_its_ceiling() {
        let problems = check(&files(&[("src/a.rs", 2_000)]), "src/a.rs 2000\n");
        assert_eq!(problems, Vec::<String>::new());
    }

    #[test]
    fn passes_a_listed_file_under_its_ceiling_and_over_the_cap() {
        let problems = check(&files(&[("src/a.rs", 1_800)]), "src/a.rs 2000\n");
        assert_eq!(problems, Vec::<String>::new());
    }

    #[test]
    fn flags_a_listed_file_over_its_ceiling() {
        let problems = check(&files(&[("src/a.rs", 2_001)]), "\nsrc/a.rs 2000\n");
        assert_eq!(
            problems,
            vec!["src/a.rs: 2001 lines, over its ceiling of 2000 lines in \
                 structure/file-size.baseline:2; split it by topic into sibling files"
                .to_owned()]
        );
    }

    #[test]
    fn flags_a_listed_file_back_under_the_cap() {
        let problems = check(&files(&[("src/a.rs", 1_500)]), "src/a.rs 2000\n");
        assert_eq!(
            problems,
            vec![
                "structure/file-size.baseline:1: src/a.rs has 1500 lines, at or under the cap \
                 of 1500; delete the line"
                    .to_owned()
            ]
        );
    }

    #[test]
    fn flags_a_listed_file_that_is_not_tracked() {
        let problems = check(&files(&[("src/b.rs", 10)]), "src/a.rs 2000\n");
        assert_eq!(
            problems,
            vec![
                "structure/file-size.baseline:1: src/a.rs names no tracked Rust file under src/; \
                 delete the line"
                    .to_owned()
            ]
        );
    }

    #[test]
    fn flags_a_line_that_is_not_a_path_and_a_ceiling() {
        let problems = check(
            &files(&[("src/a.rs", 10)]),
            "src/a.rs\nsrc/a.rs many\nsrc/a.rs 2000 extra\n",
        );
        assert_eq!(
            problems,
            vec![
                "structure/file-size.baseline:1: expected `<path> <ceiling>`, found `src/a.rs`"
                    .to_owned(),
                "structure/file-size.baseline:2: expected `<path> <ceiling>`, found \
                 `src/a.rs many`"
                    .to_owned(),
                "structure/file-size.baseline:3: expected `<path> <ceiling>`, found \
                 `src/a.rs 2000 extra`"
                    .to_owned(),
            ]
        );
    }

    #[test]
    fn flags_a_file_listed_twice() {
        let problems = check(
            &files(&[("src/a.rs", 1_900)]),
            "src/a.rs 2000\nsrc/a.rs 1900\n",
        );
        assert_eq!(
            problems,
            vec!["structure/file-size.baseline:2: src/a.rs is listed twice".to_owned()]
        );
    }

    #[test]
    fn reports_problems_in_file_order() {
        let problems = check(&files(&[("src/b.rs", 1_600), ("src/a.rs", 1_700)]), "");
        assert_eq!(
            problems,
            vec![
                "src/a.rs: 1700 lines, over the cap of 1500 lines; split it by topic into \
                 sibling files"
                    .to_owned(),
                "src/b.rs: 1600 lines, over the cap of 1500 lines; split it by topic into \
                 sibling files"
                    .to_owned(),
            ]
        );
    }
}
