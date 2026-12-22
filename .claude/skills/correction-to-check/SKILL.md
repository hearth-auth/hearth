---
name: correction-to-check
description: Ratchet a correction into Hearth's structure, as an API change or a deterministic check. Use when the user corrects a code pattern ("don't do X here", "always use Y"), or when a review finds a pattern that agents will copy.
---

A correction in chat fixes one place. A **ratchet** fixes the pattern: the wrong code no longer compiles, or a check refuses it with a message that names the right way (#1017).

## 1. State the rule

Write one sentence: what is wrong, and what is right. Search the tree for every other site of the pattern, tests included.

Done when you have the sentence, the list of sites, and the reason the user gave. If the correction is about one place only, or needs judgment at each site, fix the sites, tell the user that it does not become a check, and stop.

## 2. Pick the highest rung that holds

1. **API change.** The wrong code does not compile: a newtype, a private constructor, `#[must_use]`, a type-state, one owner module that exposes a named method. An agent uses it correctly from the signature alone, and there is one way only.
2. **Existing linter.** A clippy lint set to `deny` in `[workspace.lints.clippy]`, a `disallowed-methods`, `disallowed-types` or `disallowed-macros` entry in `clippy.toml`, a ban in `deny.toml`, or a rustc attribute.
3. **`xtask` check.** A `syn` or token scan. Copy the shape of a small one: `xtask/src/errors.rs` (every site) or `xtask/src/sizes.rs` (with a baseline).
4. **Test over files** that `syn` cannot read, such as templates: `tests/ui_theme_lint.rs`.

Done when you can say why each rung above the chosen one does not hold.

## 3. Prove it red, then build it

Write the tests first: one for the wrong code, one for the right code, one for each near miss that must pass. Then write the check.

- Its message says what is wrong, the right way, and the path of the owner API. The agent that reads it has no other context.
- It has no escape hatch at the site: no marker comment and no `reason =` attribute. An exception is a line in a `structure/` file, which `make weaker-check` guards.
- A new `xtask` check gets a `<name> check` line in the `structure-check` target of the `Makefile`; the hooks and CI read it from there. A new `structure/` file also gets its rule in `xtask/src/weaker.rs`.

Done when the check fails on the code that the user corrected, and names that line.

## 4. Take the tree to zero

Fix every site from step 1. When there are too many for one change, add a baseline that only shrinks, and tell the user its size.

Done when `make structure-check`, `make weaker-check` and `make clippy` pass.

## 5. Replace the prose

The rule gets at most one line in `CLAUDE.md`, next to its neighbours: the right way, and the check that enforces it. Delete the prose that the check replaces, in `CLAUDE.md` and in `docs/dev/`.

Done when the rule is in one place. Then report to the user: the rung, the message that an agent will see, and the number of sites fixed.
