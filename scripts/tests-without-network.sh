#!/usr/bin/env bash
# nextest setup script (.config/nextest.toml): every test, and every server that
# a test starts, sends calls to outside services to a port where nobody answers.
# Otherwise the leaked-password lookup reaches the real service on one machine
# and not on another, and the same test gives two answers.
set -euo pipefail

for name in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy ALL_PROXY all_proxy; do
  echo "$name=http://127.0.0.1:9" >>"$NEXTEST_ENV"
done
for name in NO_PROXY no_proxy; do
  echo "$name=localhost,127.0.0.1,::1,127.0.0.0/8" >>"$NEXTEST_ENV"
done
