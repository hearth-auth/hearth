#!/usr/bin/env bash
# Self-test for scripts/check-doc-samples.py: a page with one wrong call in
# each language is refused, and the same page with the right calls passes.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

page() { # page <Go method> <Python import> <TypeScript option> <Go brace>
  cat <<EOF
\`\`\`go
import "example.com/not/installed"
if _, err := client.$1(ctx, accessToken); err != nil $4
	return
}
\`\`\`
\`\`\`python
from hearth import HearthClient, $2
client = HearthClient(base_url=BASE, realm_id=REALM)
\`\`\`
\`\`\`ts
import { HearthClient } from "@hearth-auth/sdk";
const hearth = new HearthClient({ $3: "https://auth.example.com/realms/acme", realmId });
\`\`\`
EOF
}

page UserInfo HearthError issuerUrl "{" > "$tmp/right.md"
page LogOff OAuthFlowError url "{" > "$tmp/wrong.md"
page UserInfo HearthError issuerUrl "// {" > "$tmp/syntax.md"

python3 scripts/check-doc-samples.py "$tmp/right.md"
if out=$(python3 scripts/check-doc-samples.py "$tmp/wrong.md"); then
  echo "FAIL: wrong calls passed"; exit 1
fi
for name in LogOff OAuthFlowError "'url' does not exist"; do
  grep -qF "$name" <<< "$out" || { echo "FAIL: $name was not reported"; echo "$out"; exit 1; }
done
cat > "$tmp/undeclared.md" <<'EOF'
~~~py
client.nothing_like_it(1, 2)
~~~
```ts
await client.nothingLikeIt(1, 2);
await admin.nothingOfTheKind();
```
```python
from hearth.nowhere import Foo
```
```ts
import { x } from "@hearth/sdk";
import { y } from "@hearth-auth/sdk/nowhere";
```
```go
import "github.com/hearth-auth/hearth/sdks/go/hearth"
```
```go
import "github.com/hearth-auth/hearth/sdks/go/v7/nowhere"
```
EOF
out=$(python3 scripts/check-doc-samples.py "$tmp/undeclared.md") && { echo "FAIL: undeclared client passed"; exit 1; }
for name in nothing_like_it nothingLikeIt nothingOfTheKind hearth.nowhere @hearth/sdk \
  @hearth-auth/sdk/nowhere sdks/go/hearth sdks/go/v7/nowhere; do
  grep -qF "$name" <<< "$out" || { echo "FAIL: $name was not reported"; echo "$out"; exit 1; }
done
if out=$(python3 scripts/check-doc-samples.py --lang go "$tmp/syntax.md"); then
  echo "FAIL: a syntax error passed"; exit 1
fi
echo "check-doc-samples self-test passed"
