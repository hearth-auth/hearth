use std::collections::BTreeMap;

use super::{check, Tree};

#[derive(Clone, Default)]
struct Files {
    files: BTreeMap<&'static str, &'static str>,
    attributes: Vec<String>,
}

impl Files {
    fn of(file: &'static str, text: &'static str) -> Self {
        Self {
            files: BTreeMap::from([(file, text)]),
            attributes: Vec::new(),
        }
    }

    fn attributes(attributes: &[&str]) -> Self {
        Self {
            files: BTreeMap::new(),
            attributes: attributes.iter().map(|a| (*a).to_owned()).collect(),
        }
    }
}

impl Tree for Files {
    fn read(&self, file: &str) -> Result<String, String> {
        Ok(self.files.get(file).copied().unwrap_or_default().to_owned())
    }

    fn lint_attributes(&self) -> Result<Vec<String>, String> {
        Ok(self.attributes.clone())
    }
}

fn change(file: &'static str, old: &'static str, new: &'static str) -> Vec<String> {
    check(&Files::of(file, old), &Files::of(file, new)).expect("valid files")
}

const NONE: [&str; 0] = [];

#[test]
fn the_total_of_a_lint_may_not_grow() {
    let old = "src/a.rs clippy::x 2\nsrc/b.rs clippy::x 1\n";
    let new = "src/a.rs clippy::x 2\nsrc/b.rs clippy::x 2\n";
    assert_eq!(
        change("structure/allows.baseline", old, new),
        ["structure/allows.baseline: clippy::x goes from 3 to 4"]
    );
}

#[test]
fn an_allow_may_move_to_another_file() {
    let old = "src/a.rs clippy::x 2\n";
    let new = "src/a/b.rs clippy::x 1\nsrc/a/c.rs clippy::x 1\n";
    assert_eq!(change("structure/allows.baseline", old, new), NONE);
}

#[test]
fn an_allow_for_a_new_lint_is_weaker() {
    assert_eq!(
        change("structure/allows.baseline", "", "src/a.rs dead_code 1\n"),
        ["structure/allows.baseline: dead_code goes from 0 to 1"]
    );
}

#[test]
fn a_ceiling_may_fall_but_not_rise() {
    for file in ["structure/file-size.baseline", "structure/mod-rs.baseline"] {
        assert_eq!(change(file, "src/a.rs 1700\n", "src/a.rs 1600\n"), NONE);
        assert_eq!(change(file, "src/a.rs 1700\n", ""), NONE);
        assert_eq!(
            change(file, "src/a.rs 1700\n", "src/a.rs 1701\nsrc/b.rs 9\n"),
            [
                format!("{file}: src/a.rs goes from 1700 to 1701"),
                format!("{file}: src/b.rs goes from 0 to 9"),
            ]
        );
    }
}

#[test]
fn a_new_test_sleep_is_weaker_and_a_new_reason_is_not() {
    let file = "structure/test-sleeps.baseline";
    assert_eq!(
        change(file, "tests/a.rs f old text\n", "tests/a.rs f new\n"),
        NONE
    );
    assert_eq!(
        change(file, "", "tests/a.rs f a reason\n"),
        ["structure/test-sleeps.baseline: tests/a.rs f is new"]
    );
}

#[test]
fn an_admin_route_may_not_join_the_unchecked_ones() {
    let file = "structure/admin-check.baseline";
    let old = "GET /a list_a\nGET /b list_b\n";
    assert_eq!(change(file, old, "GET /a list_a\n"), NONE);
    assert_eq!(change(file, "", old), NONE);
    assert_eq!(
        change(file, old, "GET /a list_a\nGET /c list_c\n"),
        ["structure/admin-check.baseline: GET /c list_c is new"]
    );
}

#[test]
fn a_new_owner_is_weaker() {
    assert_eq!(
        change(
            "structure/spawn.owners",
            "src/cluster/\n",
            "src/cluster/node.rs\nsrc/x.rs\n"
        ),
        ["structure/spawn.owners: src/x.rs is new"]
    );
    assert_eq!(
        change("structure/json-value.owners", "src/a.rs\n", ""),
        NONE
    );
}

#[test]
fn an_enforced_path_may_not_go() {
    let file = "structure/comments.paths";
    assert_eq!(change(file, "src/a\nsrc/b.rs\n", "src\n"), NONE);
    assert_eq!(
        change(file, "src/a\nsrc/ab\n", "src/a\n"),
        ["structure/comments.paths: src/ab is gone"]
    );
}

#[test]
fn a_layer_may_not_gain_a_use_of_a_known_module() {
    let old = "protocol\nidentity rbac\ncore\nidentity -> rbac\n";
    assert_eq!(
        change(
            "structure/layers",
            old,
            "protocol\nidentity rbac\nfresh\ncore\nidentity -> rbac\n"
        ),
        NONE
    );
    assert_eq!(
        change(
            "structure/layers",
            old,
            "protocol\nidentity rbac\ncore\nidentity -> rbac\nrbac -> identity\n"
        ),
        ["structure/layers: rbac may now use identity"]
    );
    assert_eq!(
        change(
            "structure/layers",
            old,
            "identity rbac\nprotocol\ncore\nidentity -> rbac\n"
        ),
        [
            "structure/layers: identity may now use protocol",
            "structure/layers: rbac may now use protocol"
        ]
    );
}

#[test]
fn a_lint_level_may_not_fall() {
    let old = "[workspace.lints.clippy]\npedantic = { level = \"warn\", priority = -1 }\nunwrap_used = \"deny\"\nshadow = \"allow\"\n";
    let new = "[workspace.lints.clippy]\npedantic = { level = \"allow\", priority = -1 }\nnew_one = \"allow\"\nstricter = \"deny\"\n";
    assert_eq!(
        change("Cargo.toml", old, new),
        [
            "Cargo.toml: workspace.lints.clippy.pedantic goes from warn to allow",
            "Cargo.toml: workspace.lints.clippy.unwrap_used = \"deny\" is gone",
            "Cargo.toml: workspace.lints.clippy.new_one = \"allow\" is new"
        ]
    );
}

#[test]
fn a_crate_may_not_leave_the_workspace_lints() {
    assert_eq!(
        change(
            "test-support/Cargo.toml",
            "[lints]\nworkspace = true\n",
            "[package]\nname = \"a\"\n"
        ),
        ["test-support/Cargo.toml: lints.workspace = true is gone"]
    );
}

#[test]
fn clippy_toml_keeps_its_bans_and_limits() {
    let old = "cognitive-complexity-threshold = 25\ndisallowed-methods = [{ path = \"a::b\", reason = \"r\" }, \"c::d\"]\n";
    let new = "cognitive-complexity-threshold = 30\ntoo-many-lines-threshold = 500\nallow-dbg-in-tests = true\ndisallowed-methods = [\"c::d\"]\n";
    assert_eq!(
        change("clippy.toml", old, new),
        [
            "clippy.toml: disallowed-methods no longer has a::b",
            "clippy.toml: cognitive-complexity-threshold goes from 25 to 30",
            "clippy.toml: too-many-lines-threshold goes from the default to 500",
            "clippy.toml: allow-dbg-in-tests = true is new"
        ]
    );
}

#[test]
fn deny_toml_keeps_its_bans() {
    let old = "[bans]\n[[bans.deny]]\nname = \"openssl\"\n[[bans.deny]]\nname = \"diesel\"\n[[bans.deny]]\nname = \"aws\"\nwrappers = [\"rcgen\"]\n";
    let new = "[bans]\ndeny = [{ name = \"diesel\", wrappers = [\"x\"] }, { name = \"aws\", wrappers = [\"rcgen\", \"y\"] }]\n";
    assert_eq!(
        change("deny.toml", old, new),
        [
            "deny.toml: y may now use aws",
            "deny.toml: the ban on diesel now has wrappers",
            "deny.toml: the ban on openssl is gone"
        ]
    );
}

#[test]
fn a_check_may_not_leave_the_makefile() {
    assert_eq!(
        change(
            "Makefile",
            "structure-check:\n\tcargo run -q -p xtask -- spawns check || status=1; \\\n\tcargo run -q -p xtask -- layers check || status=1; \\\n",
            "structure-check:\n\tcargo run -q -p xtask -- layers check || status=1; \\\n"
        ),
        ["Makefile: xtask spawns check is gone"]
    );
}

#[test]
fn a_gate_may_not_leave_ci() {
    let old = "- name: make structure-check\n  run: make structure-check\n";
    let new = "- name: make structure-check\n  run: true\n# make structure-check\n";
    assert_eq!(
        change(".github/workflows/ci.yml", old, new),
        [".github/workflows/ci.yml: make structure-check is gone"]
    );
}

#[test]
fn a_lint_attribute_may_not_go() {
    let old = Files::attributes(&[
        "#![deny(clippy::print_stdout, clippy::dbg_macro)]",
        "#![forbid(unsafe_code)]",
        "#![forbid(unsafe_code)]",
    ]);
    let new = Files::attributes(&["#![deny(clippy::dbg_macro)]", "#![forbid(unsafe_code)]"]);
    assert_eq!(check(&old, &old).expect("valid files"), NONE);
    assert_eq!(
        check(&old, &new).expect("valid files"),
        [
            "src/: #![deny(clippy::print_stdout)] was in 1 place(s), now 0",
            "src/: #![forbid(unsafe_code)] was in 2 place(s), now 1"
        ]
    );
}

#[test]
fn a_file_that_does_not_parse_is_an_error() {
    let broken = check(&Files::default(), &Files::of("Cargo.toml", "[lints\n"));
    assert!(broken.is_err_and(|message| message.starts_with("Cargo.toml: ")));
}
