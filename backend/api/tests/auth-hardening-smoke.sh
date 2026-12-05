#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "=== Verify isolated test environment ==="

grep -qx 'DB_NAME=vetclinic_auth_test' .env
grep -qx 'DB_USER=vetclinic_auth_lab' .env
grep -qx 'PORT=3002' .env
git check-ignore -q .env

if [[ "${NODE_ENV:-}" == "production" ]] ||
   grep -Eq '^NODE_ENV=production[[:space:]]*$' .env; then
    echo "STOP: Production environment"
    exit 1
fi

echo "PASS: Isolated environment"

echo "=== JavaScript syntax ==="

for file in \
  app.js \
  db.js \
  routes/auth.js \
  lib/authRateLimit.js \
  lib/mysqlRateLimitStore.js \
  lib/passwordSecurity.js
do
    node --check "$file"
    echo "PASS: $file"
done

echo "=== Security dependencies ==="

npm ls argon2 express-rate-limit express-mysql-session \
  --depth=0

echo "=== Argon2id smoke test ==="

node --input-type=module <<'JS'
import assert from "node:assert/strict";
import argon2 from "argon2";

const password = "isolated-test-password";
const hash = await argon2.hash(password, {
    type: argon2.argon2id
});

assert.ok(hash.startsWith("$argon2id$"));
assert.equal(await argon2.verify(hash, password), true);
assert.equal(await argon2.verify(hash, "wrong-password"), false);

console.log("PASS: Argon2id hashing");
console.log("PASS: Correct password verification");
console.log("PASS: Incorrect password rejection");
JS

echo "=== ALL SMOKE TESTS PASSED ==="
