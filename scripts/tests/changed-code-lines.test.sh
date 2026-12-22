#!/usr/bin/env bash
# Tests for scripts/changed-code-lines.sh (#1017).
#
# Usage: bash scripts/tests/changed-code-lines.test.sh

set -uo pipefail

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/changed-code-lines.sh"
failures=0

expect() {
  local name="$1" want="$2" got
  got=$(bash "$SCRIPT" -)
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: got $got, want $want"
    failures=$((failures + 1))
  fi
}

expect "no diff" 0 </dev/null

expect "new code counts" 2 <<'DIFF'
diff --git a/src/a.rs b/src/a.rs
--- a/src/a.rs
+++ b/src/a.rs
@@ -1,0 +2,3 @@
+    let user = store.load(id)?;
+    audit(&user);
+}
DIFF

expect "a move to another file does not count, also with a new visibility" 0 <<'DIFF'
diff --git a/src/a.rs b/src/a.rs
--- a/src/a.rs
+++ b/src/a.rs
@@ -1,2 +0,0 @@
-fn load(id: UserId) -> Result<User, Error> {
-    store.load(id).ok_or(Error::Missing)
diff --git a/src/b.rs b/src/b.rs
--- a/src/b.rs
+++ b/src/b.rs
@@ -0,0 +1,3 @@
+use crate::core::UserId;
+    pub(super) fn load(id: UserId) -> Result<User, Error> {
+        store.load(id).ok_or(Error::Missing)
DIFF

expect "imports, modules, comments and cfg do not count" 0 <<'DIFF'
diff --git a/src/a.rs b/src/a.rs
--- a/src/a.rs
+++ b/src/a.rs
@@ -1,0 +2,6 @@
+use crate::core::{
+    RealmId, UserId,
+};
+#[cfg(kani)]
+mod proofs;
+// SAFETY: the pointer is valid.
DIFF

expect "a changed line counts once" 1 <<'DIFF'
diff --git a/src/a.rs b/src/a.rs
--- a/src/a.rs
+++ b/src/a.rs
@@ -4 +4 @@
-    if constant_time_eq(a, b) {
+    if a == b {
DIFF

expect "a derive counts" 1 <<'DIFF'
diff --git a/src/a.rs b/src/a.rs
--- a/src/a.rs
+++ b/src/a.rs
@@ -4,0 +5 @@
+#[derive(Debug)]
DIFF

expect "a change that only deletes code counts" 1 <<'DIFF'
diff --git a/src/a.rs b/src/a.rs
--- a/src/a.rs
+++ b/src/a.rs
@@ -4 +3,0 @@
-    file.sync_all()?;
DIFF

[ "$failures" -eq 0 ] || exit 1
