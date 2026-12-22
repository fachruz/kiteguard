#!/bin/sh
# Fails if the try-it page and the extension stop shipping the same policy.
set -eu
cd "$(dirname "$0")/.."
sha256sum docs/policy.js extension/policy.js
cmp docs/policy.js extension/policy.js
node --test test/policy-bypass.test.cjs
echo "policy parity OK"
