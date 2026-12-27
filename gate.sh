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
require_version() {
    said=$("$1" --version 2>&1) || said="no $1: $said"
    has=$(printf '%s\n' "$said" | sed -nE "s/^$1 ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p")
    if [ "$(printf '%s\n' "$2" "$has" | sort -t. -k1,1n -k2,2n -k3,3n | sed -n 1p)" != "$2" ]; then
        echo "gate: \`$1 check\` needs $1 $2 or newer, got '$said'. Run brew upgrade sunfmin/tap/$1 (or brew install sunfmin/tap/$1)." >&2
        exit 1
    fi
}
# Check the development version, then the release build and formula.
DIST=target/release-dry packaging/release.sh dry >/dev/null
require_version sendoff 0.1.0
sendoff check
# Each stand-in answers its cases and each promise has its test.
require_version truefit 0.1.44
truefit check >/dev/null || truefit check
