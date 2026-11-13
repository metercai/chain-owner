#!/usr/bin/env bash
# Install/locate Rust 1.88.0 inside the repository, so sandboxed environments
# never need to write ~/.rustup.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export RUSTUP_HOME="${RUSTUP_HOME:-$ROOT/.rustup}"
export CARGO_HOME="${CARGO_HOME:-$ROOT/.cargo-home}"
mkdir -p "$RUSTUP_HOME" "$CARGO_HOME"

if ! command -v rustup >/dev/null 2>&1; then
  echo "rustup not found; install rustup first (https://rustup.rs)" >&2
  exit 1
fi

if ! rustup toolchain list | grep -q '^1\.88\.0'; then
  rustup toolchain install 1.88.0 --profile minimal \
    --component rustfmt --component clippy
fi

rustup run 1.88.0 rustc --version
rustup run 1.88.0 cargo --version
echo "RUSTUP_HOME=$RUSTUP_HOME"
echo "CARGO_HOME=$CARGO_HOME"
