use std::path::Path;

const CRATE: &str = "arc-swap";

fn read(relative: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("could not read {}: {e}", path.display()))
}

#[test]
fn arc_swap_is_not_a_declared_dependency() {
    let manifest = read("Cargo.toml");
    let declared: Vec<&str> = manifest
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default())
        .filter(|code| code.contains(CRATE) || code.contains("arc_swap"))
        .collect();
    assert!(
        declared.is_empty(),
        "Cargo.toml declares {CRATE} again: {declared:?}. It corrupts the heap under \
         load + rcu (task 26.1); use hearth::core::EpochCell on the hot path or \
         hearth::core::SwapCell elsewhere."
    );
}

#[test]
fn arc_swap_is_not_in_the_dependency_graph() {
    let needle = format!("name = \"{CRATE}\"");
    for lockfile in ["Cargo.lock", "fuzz/Cargo.lock"] {
        let lock = read(lockfile);
        assert!(
            lock.contains("[[package]]"),
            "{lockfile} does not look like a lockfile — the guard would pass vacuously"
        );
        assert!(
            !lock.lines().any(|line| line.trim() == needle),
            "{lockfile} resolves {CRATE}: some dependency pulls it back into the build. \
             Run `cargo tree -i {CRATE}` to find which, and see task 26.5 for why it \
             must stay out."
        );
    }
}
