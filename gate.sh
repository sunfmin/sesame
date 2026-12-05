#!/bin/sh
# The gate: what must pass before anything lands.
set -e
cd "$(dirname "$0")"
cargo fmt --all --check
# Flux runs first, alone, before anything else is built: every function of
# every pure crate (crates/*, `[package.metadata.flux]`) checked, none
# trusted or ignored (`agent-cli help flux`).
./verify.sh --gate
# Each document in its home, within its budget (docfit.toml).
docfit check >/dev/null || docfit check
cargo clippy --workspace --all-targets --quiet -- -D warnings
# The tests, measured against .slimfit/baseline.json.
slimfit check
# The release build: both arches, universal, the formula (ADR 0003).
DIST=target/release-dry packaging/release.sh dry >/dev/null
# Each stand-in answers every case of its contract (truefit.toml).
truefit contract >/dev/null || truefit contract
