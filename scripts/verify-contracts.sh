#!/usr/bin/env bash
# M0 contract guards. The full guard set is added as contracts are frozen in M1.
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
test -f docs/Wire-Compatibility.md
test -f docs/openapi.yaml

grep -q 'pub trait ChainOwnerSdk' crates/chain-owner-sdk/src/sdk.rs
grep -q 'pub struct EmbeddedChainOwner' crates/chain-owner-sdk/src/embedded.rs
grep -q 'route("/delegated-anchors"' services/centralized-chain/src/api.rs
grep -q 'route("/genesis"' services/centralized-chain/src/api.rs
grep -q 'route("/events"' services/centralized-chain/src/api.rs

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

echo "[OK] v0.1.0 contracts"
