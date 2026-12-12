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
# Every tie truefit judges without the real system, in one run (`truefit
# check --help`): each stand-in found declared and answering its cases, each
# promise checked by its test. A truefit older than 0.1.44, the first with
# `check`, is refused naming the upgrade, never run in an older step's place.
truefit_said=$(truefit --version 2>&1) || truefit_said="no truefit: $truefit_said"
truefit_has=$(printf '%s\n' "$truefit_said" | sed -n 's/^truefit \([0-9]*\.[0-9]*\.[0-9]*\).*/\1/p')
if [ "$(printf '%s\n' 0.1.44 "$truefit_has" | sort -t. -k1,1n -k2,2n -k3,3n | sed -n 1p)" != 0.1.44 ]; then
    echo "gate: \`truefit check\` needs truefit 0.1.44 or newer, and this is: $truefit_said. Upgrade it: brew upgrade sunfmin/tap/truefit" >&2
    exit 1
fi
truefit check >/dev/null || truefit check
