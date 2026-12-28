#!/usr/bin/env bash
# v0.1 contract guards.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

test -f Cargo.toml
test -f crates/chain-owner-sdk/Cargo.toml
test -f services/centralized-chain/Cargo.toml
test -f configs/chain-owner-sdk.toml.example
test -f configs/centralized-chain.toml.example
test -f docs/ChainOwnerSdk-Interface-Contract.md
test -f docs/CentralizedChain-Service-Contract.md
test "$(find docs -maxdepth 1 -type f | wc -l | tr -d ' ')" = "4"

grep -q 'pub trait ChainOwnerSdk' crates/chain-owner-sdk/src/sdk.rs
grep -q 'pub struct GovernanceRules' crates/chain-owner-sdk/src/embedded.rs
grep -q 'pub struct AuthorizedEmbedded' crates/chain-owner-sdk/src/embedded.rs
grep -q 'route("/delegated-anchors"' services/centralized-chain/src/api.rs
grep -q 'participants/by-did/{did}/attested' services/centralized-chain/src/api.rs
grep -q 'services/{service_id}/attested' services/centralized-chain/src/api.rs
grep -q 'idempotency_key' services/centralized-chain/src/api.rs
grep -q 'route("/genesis"' services/centralized-chain/src/api.rs
grep -q 'route("/events"' services/centralized-chain/src/api.rs
grep -q 'list_person_providers' services/centralized-chain/src/api.rs
grep -q 'pub trait PersonProviderRegistryAdmin' crates/chain-owner-sdk/src/sdk.rs

if [[ -f ../chain-sdk/src/lib.rs ]]; then
  if grep -q 'fn register_participant' ../chain-sdk/src/lib.rs; then
    echo "chain-sdk must not expose governance methods" >&2
    exit 1
  fi
fi

if grep -RIn --include='*.rs' 'PRIVATE KEY' crates services >/dev/null 2>&1; then
  echo "private key material must not appear in sources" >&2
  exit 1
fi

echo "[OK] v0.9.0 contracts"
