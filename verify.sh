#!/bin/sh
# Checks the refinement types of every crate that enables Flux (its
# Cargo.toml has `[package.metadata.flux]`), one crate at a time, so the last
# summary Flux prints in each run is that crate's. Needs Homebrew's
# `sunfmin/tap/flux-toolchain`, the newest the tap has: its `cargo-flux`
# brings the `fixpoint`, `z3` and Flux sysroot it was built with, and nothing
# here pins or builds any of them. The tree's Flux crates are pinned at the
# revision it was built from, or nothing is checked.
#
#   ./verify.sh                 check every Flux crate whole
#   ./verify.sh first           check the functions whose path contains a name
#   ./verify.sh <cargo flux arguments>
#   ./verify.sh --gate          check every Flux crate whole, as gate.sh does
#   ./verify.sh --toolchain     print the Rust nightly the gate runs on
#
# The gate runs on one nightly, the one the installed toolchain names (its
# share/flux-toolchain/inputs.json, "rust"), so it moves when the toolchain
# moves: --toolchain prints it, read without the tap, and refuses while rustup
# lacks it or a component the gate runs, naming the line that installs it.
#
# Before each crate it prints `verify: checking <its directory>` on stdout.
# Flux summarises each dependency too: a crate's summary is the last one
# before its run's `build-finished`, the crate being the last one compiled.
# Every summary is held back, and the run ends, green or red, with one line a
# Flux crate, `verify: <its directory>: <n> checked; <n> trusted; <n> ignored`
# (or why it has none), after each crate's report of its slowest functions.
#
# With --gate, every function of every Flux crate must be checked: none is
# taken on trust. Flux says so itself, in the summary that ends its run on a
# crate, so an exemption counts however it is written.
set -e
cd "$(dirname "$0")"
formula=sunfmin/tap/flux-toolchain
# brew where the PATH has it, or in either place it installs to.
brew=$(command -v brew 2>/dev/null) || brew=
[ -n "$brew" ] || for b in "$HOME/homebrew/bin/brew" /opt/homebrew/bin/brew; do
    [ -x "$b" ] && brew=$b && break
done
if [ -z "$brew" ]; then
    echo "verify: Flux comes from Homebrew's $formula, and no brew is on the PATH, in ~/homebrew or in /opt/homebrew: install Homebrew, then: brew install $formula" >&2
    exit 1
fi
if ! "$brew" list --versions "$formula" 2>/dev/null | grep -q .; then
    echo "verify: $formula is not installed. Install it: brew install $formula" >&2
    exit 1
fi
prefix=$("$brew" --prefix "$formula")
inputs=$prefix/share/flux-toolchain/inputs.json
if [ "${1:-}" = --toolchain ]; then
    rust=$(sed -n 's/^ *"rust": *"\(nightly-[0-9-]*\)".*/\1/p' "$inputs" 2>/dev/null) || rust=
    if [ -z "$rust" ]; then
        echo "verify: $formula names no Rust nightly in $inputs. Reinstall it: brew reinstall $formula" >&2
        exit 1
    fi
    has=$(rustup component list --installed --toolchain "$rust" 2>/dev/null) || has=
    for component in rustfmt clippy llvm-tools; do
        if ! echo "$has" | grep -q "^$component"; then
            echo "verify: the gate runs on $rust, the Rust nightly $formula names, and rustup lacks it or its $component. Install it: rustup toolchain install $rust --profile minimal --component rustfmt,clippy,llvm-tools-preview" >&2
            exit 1
        fi
    done
    echo "$rust"
    exit 0
fi
# The tap is read fresh before it is compared with: the newest is the newest
# the tap has now. A host that cannot reach it compares with what it last read.
"$brew" update --quiet >/dev/null 2>&1 ||
    echo "verify: brew update failed: $formula is compared with the tap as this host last read it" >&2
if "$brew" outdated --quiet "$formula" 2>/dev/null | grep -q .; then
    echo "verify: $formula $("$brew" list --versions "$formula" | cut -d' ' -f2-) is not the newest the tap has. Upgrade it: brew upgrade $formula" >&2
    exit 1
fi
# The Flux crates the tree depends on are at the revision this toolchain was
# built from, as its share/flux-toolchain/inputs.json records it: spec crates
# from another revision fail in ways that look like the crate's own bug.
built=$(sed -n 's/^ *"flux": *"\([0-9a-f]\{40\}\)".*/\1/p' "$inputs" 2>/dev/null) || built=
if [ -z "$built" ]; then
    echo "verify: $formula names no Flux revision in $inputs. Reinstall it: brew reinstall $formula" >&2
    exit 1
fi
pinned=$(sed -n 's|.*git = "https://github.com/flux-rs/flux.git", rev = "\([^"]*\)".*|\1|p' Cargo.toml crates/*/Cargo.toml 2>/dev/null | sort -u | grep -vx "$built" | paste -sd' ' -)
if [ -n "$pinned" ]; then
    echo "verify: Cargo.toml pins Flux at $pinned, and $formula was built from $built. Pin every flux-rs.git dependency at rev = \"$built\", then run cargo update --workspace. \`agent-cli upgrade\` rewrites only a manifest still headed as the skeleton's; for one of the tool's own, its \`pin\` finding names the rev to write" >&2
    exit 1
fi
# The tap's cargo-flux comes first, so no cargo-flux an older install left in
# ~/.cargo/bin is the one run: it puts its own fixpoint and z3 first.
# cargo-flux re-invokes `cargo +<its nightly>`, which only rustup's cargo
# understands, and rustup needs some toolchain to start from.
PATH="$prefix/bin:$HOME/.cargo/bin:$PATH"
: "${RUSTUP_TOOLCHAIN:=$(rustup toolchain list | head -1 | cut -d' ' -f1)}"
export PATH RUSTUP_TOOLCHAIN
# Every run, the gate's or a hand's, stops a solver query of one function past
# twenty seconds as an error naming it, checks on past it so one run names
# every slow function, and times each, the file of timings kept out of the
# tree: a run is never held up by one query.
FLUXFLAGS="-Ftimings -Ffixpoint-timeout=20 -Fcatch-bugs -Flog-dir=$PWD/target/flux-log${FLUXFLAGS:+ $FLUXFLAGS}"
export FLUXFLAGS
gate=
[ "${1:-}" != --gate ] || { gate=1 && shift; }
case "${1:-}" in
"" | -* | check) ;;
*) set -- check --only-check="def:$1" ;;
esac
crates=$(LC_ALL=C grep -l '^\[package\.metadata\.flux\]' crates/*/Cargo.toml)
if [ -z "$crates" ]; then
    echo "verify: no crate enables Flux: a pure crate's Cargo.toml has [package.metadata.flux] with enabled = true" >&2
    exit 1
fi
check() {
    for manifest in $crates; do
        echo "verify: checking ${manifest%/Cargo.toml}"
        cargo flux "$@" --manifest-path "$manifest" || return
    done
}
log=$(mktemp)
trap 'rm -f "$log" "$log".*' EXIT
# Flux's output passes through as it comes, but for its summaries and its
# timing reports: each crate's verdict and its slowest functions are said once
# Flux has ended, so no dependency's summary reads as the crate's.
{
    check "$@" --message-format=json-render-diagnostics 2>&1 && status=0 || status=$?
    echo "$status" >"$log.status"
} | awk -v verdicts="$log.verdicts" -v timings="$log.timings" '
    /^verify: checking / { crate = substr($0, 18); summary = ""; report = ""; print; fflush(); next }
    /^\{/ {
        if (/"reason":"build-finished"/) {
            print crate "\t" (summary == "" ? "Flux printed no summary" : summary) > verdicts
            printf "%s:\n%s", crate, (report == "" ? "Flux reported no timings.\n" : report) > timings
            crate = ""
        }
        next
    }
    /Timing Report/ { report = ""; in_report = 1 }
    in_report && !/^(───|Total running time:|Functions checked:|Min:|Max:|Mean:|Std\. Dev\.:|Top 5 Functions|• )/ { in_report = 0 }
    in_report { report = report $0 "\n"; next }
    /^summary\./ {
        summary = $0
        sub(/^summary\. /, "", summary)
        if (match(summary, /[0-9]+ checked; [0-9]+ trusted; [0-9]+ ignored/)) summary = substr(summary, RSTART, RLENGTH)
        next
    }
    { print > "/dev/stderr" }
    END { if (crate != "") print crate "\tits run ended before Flux finished" > verdicts }
'
status=$(cat "$log.status")
if [ "$status" -eq 0 ] && [ -n "$gate" ]; then
    exempt=$(awk -F'\t' '$2 !~ /^[0-9]+ checked; 0 trusted; 0 ignored$/ { printf " %s", $1 }' "$log.verdicts")
    [ -z "$exempt" ] || {
        echo "verify: a Flux crate must not exempt anything from Flux (no trusted, no ignored), and Flux reports otherwise for:$exempt" >&2
        status=1
    }
fi
# Code compiled only outside Flux is code it never checks, which its summary
# cannot count: with --gate, no Flux crate has any other than a schemars derive,
# `#[cfg_attr(not(flux), derive(schemars::JsonSchema))]`, whose generated code unwraps
# a JSON literal Flux cannot prove Ok, and which the crate itself never calls.
if [ -n "$gate" ]; then
    hidden=$(for manifest in $crates; do
        grep -rn "not(flux)" "${manifest%/Cargo.toml}" --include="*.rs" 2>/dev/null || true
    done | grep -v "^[^:]*:[0-9]*:[[:space:]]*//" |
        grep -vF "#[cfg_attr(not(flux), derive(schemars::JsonSchema))]" || true)
    [ -z "$hidden" ] || {
        echo "verify: a Flux crate must not hide code from Flux behind not(flux), but a JsonSchema derive (#[cfg_attr(not(flux), derive(schemars::JsonSchema))]):" >&2
        echo "$hidden" >&2
        status=1
    }
fi
echo "verify: what Flux took longest to check, by crate:" >&2
cat "$log.timings" >&2 2>/dev/null || echo "Flux reported no timings." >&2
# The last word is each Flux crate's own verdict, green or red.
for manifest in $crates; do
    crate=${manifest%/Cargo.toml}
    verdict=$(awk -F'\t' -v crate="$crate" '$1 == crate { print $2 }' "$log.verdicts" 2>/dev/null)
    echo "verify: $crate: ${verdict:-not checked: the run stopped before it}" >&2
done
exit "$status"
