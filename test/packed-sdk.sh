#!/usr/bin/env bash
set -euo pipefail

# npm test must build the SDK first.
repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
consumer_dir="$(mktemp -d)"
trap 'rm -rf -- "$consumer_dir"' EXIT

cd "$repo_dir"
react_version="$(node -p 'require("./package-lock.json").packages["node_modules/react"].version')"
archive="$(npm pack --ignore-scripts --pack-destination "$consumer_dir" --silent)"

cd "$consumer_dir"
npm install --prefer-offline --ignore-scripts --no-audit --no-fund "./$archive" "react@$react_version"
node - <<'JS'
const assert = require("node:assert/strict");

async function checkExports() {
  for (const load of [require, (name) => import(name)]) {
    const sdk = await load("@waxseal/verify");
    const badge = await load("@waxseal/verify/badge");
    const webhooks = await load("@waxseal/verify/webhooks");

    assert.equal(typeof sdk.verifySeal, "function");
    assert.equal(typeof badge.WaxSealBadge, "function");
    assert.equal(typeof webhooks.verifyWebhookSignature, "function");
  }
  console.log("Packed SDK public exports loaded in CommonJS and ESM.");
}

checkExports().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
JS
