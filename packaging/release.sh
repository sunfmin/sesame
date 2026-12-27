#!/bin/sh
# One version of sesame (ADR 0003): this repo builds it; sunfmin/homebrew-tap's
# release workflow signs, notarizes and publishes it. factorium.toml's [cut]
# runs `packaging/release.sh prepare $FACTORIUM_VERSION` as its step and
# `publish` as its wait, off the host's heavy queue, in one worktree at the
# base's tip, then factorium tags what they left at HEAD and `brew upgrade`s
# the formula.
#
#   release.sh build <vX.Y.Z> <outdir>
#                             build aarch64 and x86_64 with the tag's version
#                             stamped (build.rs, SESAME_RELEASE; Cargo.toml is
#                             not edited), `lipo -create` them, check the
#                             universal binary says the version: <outdir> holds
#                             `sesame` and the formula `sesame.rb`, its url and
#                             sha256 left as @URL@ and @SHA256@ for the tap to
#                             fill in. Signs nothing, needs no secret.
#   release.sh prepare <vX.Y.Z>
#                             the cut's part that uses this host: build.
#                             Tags nothing, dispatches nothing; leaves in
#                             target/cut/of what publish reads
#   release.sh publish <vX.Y.Z>
#                             the cut's part that waits, after prepare in the
#                             same tree at the same commit: push the tag to
#                             origin, run the tap's release.yml on it and wait
#                             for that run, bounded (RELEASE_WAIT_LIMIT seconds
#                             from publish's start, default 2400; RELEASE_POLL
#                             seconds between polls, default 5 for the run to
#                             appear, 15 for it to end); a `gh` poll that fails
#                             is logged and tried again on the next poll. A run
#                             that lacked a runner (it failed, a job of it
#                             never given one and none that ran failed) is
#                             dispatched again, whole, on the same tag and
#                             build while the limit leaves time; any other
#                             red run fails the cut at once. Exits 75 when
#                             the limit is up for want of a runner, now or
#                             in a run before that took the time, and no job
#                             failed, for factorium to cut again; 1 on any
#                             other failure.
#                             Every red run's job annotations are printed. One
#                             that ends early cancels the run it last
#                             dispatched, also one GitHub made though the
#                             dispatch failed, before it takes its tag away;
#                             on TERM it leaves both while that run goes on or
#                             is green, else takes the tag away
#   release.sh cut <vX.Y.Z>   prepare, then publish, the limit counted from
#                             the cut's start
#   release.sh check-tag <vX.Y.Z>  exit 0 if cut would take the version, 2 if not
#   release.sh dry            what the gate runs: build at the development form
#                             X.Y.Z+<commits>.g<commit>[.dirty], check the
#                             formula, publish nothing
#
# The formula's desc is Cargo.toml's [package] description, its one home. A
# build refuses one that is empty, over 80 characters, starts with "sesame",
# says "binary" or "parses a command", or ends with a period. The formula
# carries `# audience: agent` and `# agent-when: <the skill's description>`
# exactly when the repo holds skills/sesame/SKILL.md, the description's one
# home. It must begin `Use when` and fit in 150 characters.
#
# DIST names another directory than dist/.
set -eu
cd "$(dirname "$0")/.."

# A cut runs under factorium's daemon, whose PATH may lack rustup's
# ~/.cargo/bin. Put it last, so a cargo already on PATH still comes first;
# `build` puts the pinned toolchain's own bin first below.
PATH="$PATH:$HOME/.cargo/bin"
export PATH

REPO=https://github.com/sunfmin/sesame
TAP=sunfmin/homebrew-tap
# EX_TEMPFAIL, how a cut tells factorium its release host had no room
# (`factorium help factorium-toml`, [cut]).
NO_ROOM=75
TARGETS="aarch64-apple-darwin x86_64-apple-darwin"
DIST=${DIST:-dist}

usage() {
    echo "usage: release.sh build <vX.Y.Z> <outdir> | prepare <vX.Y.Z> | publish <vX.Y.Z> | cut <vX.Y.Z> | dry | check-tag <vX.Y.Z>" >&2
    exit 2
}

# check_tag <tag>: a version tag vX.Y.Z, or usage.
check_tag() {
    case "$1" in
    v*[!0-9.]* | v*..* | v.* | v*.) usage ;;
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) usage ;;
    esac
    case "$1" in v*.*.*.*) usage ;; esac
}

# toolchain: the toolchain rust-toolchain.toml pins (the one the gate passed)
# with both targets, its own bin first on PATH: a `cargo` ahead of rustup's
# there (Homebrew's) has no Intel target, and rustup's proxy is not enough, as
# the cargo it starts still finds the `rustc` that is first on PATH. Installs
# it and adds a missing target (into ~/.rustup): the tap's runner has neither.
toolchain() {
    command -v rustup >/dev/null || {
        echo "release: building both arches needs rustup (https://rustup.rs)" >&2
        exit 1
    }
    rustup toolchain install --no-self-update >/dev/null
    # shellcheck disable=SC2086 # the targets are words
    rustup target add $TARGETS >/dev/null
    PATH="$(dirname "$(rustup which cargo)"):$PATH"
    export PATH
}

# formula_desc: $desc, Cargo.toml's [package] description, or exit 1 saying
# how it is off the standard.
formula_desc() {
    desc=$(awk '
        /^\[/ { in_package = ($0 == "[package]") }
        in_package && /^description *= *"/ {
            sub(/^description *= *"/, ""); sub(/" *$/, ""); print; exit
        }' Cargo.toml)
    lower=$(printf '%s' "$desc" | tr '[:upper:]' '[:lower:]')
    why=
    case "$lower" in
    '') why="is empty" ;;
    sesame*) why="starts with the tool's name" ;;
    *binary* | *"parses a command"*) why="says 'binary' or 'parses a command'" ;;
    *.) why="ends with a period" ;;
    esac
    [ -n "$why" ] || [ "${#desc}" -le 80 ] || why="is ${#desc} characters, over 80"
    [ -z "$why" ] || {
        echo "release: Cargo.toml's [package] description '$desc' $why" >&2
        exit 1
    }
}

# agent_lines: $audience, the formula's lines marking a tool made for agents
# (none without skills/sesame/SKILL.md), or exit 1 when the skill's
# description, on its line, quoted or not, or folded (`>` or `|`) over the
# indented lines after it, fails the checks above.
agent_lines() {
    audience=
    skill=skills/sesame/SKILL.md
    [ -f "$skill" ] || return 0
    when=$(awk '
        NR == 1 && $0 == "---" { front = 1; next }
        front && $0 == "---" { exit }
        front && folded && /^[ \t]/ { sub(/^[ \t]+/, ""); text = text (text == "" ? "" : " ") $0; next }
        front && folded { exit }
        front && /^description:/ {
            v = $0; sub(/^description:[ \t]*/, "", v)
            if (v ~ /^[>|][-+]?$/) { folded = 1; next }
            if (v ~ /^".*"$/ || v ~ /^\047.*\047$/) v = substr(v, 2, length(v) - 2)
            text = v; exit
        }
        END { print text }
    ' "$skill")
    case "$when" in
    "Use when"*) ;;
    *)
        echo "release: $skill's description does not begin with \`Use when\`, saying when an agent should reach for sesame: $when" >&2
        exit 1
        ;;
    esac
    [ "$(printf '%s' "$when" | LC_ALL=C.UTF-8 wc -m)" -le 150 ] || {
        echo "release: $skill's description is over 150 characters" >&2
        exit 1
    }
    audience="
  # audience: agent
  # agent-when: $when"
}

# build <release or empty> <outdir>: the universal binary and the formula in
# <outdir>; answers (in $version) the version the binary says. An empty
# release builds the development form.
build() {
    formula_desc
    agent_lines
    toolchain
    # build.rs takes a set SESAME_RELEASE, even an empty one, as the version.
    if [ -n "$1" ]; then export SESAME_RELEASE="$1"; else unset SESAME_RELEASE; fi
    slices=
    for target in $TARGETS; do
        cargo build --release --locked --quiet -p sesame --target "$target"
        slices="$slices target/$target/release/sesame"
    done
    rm -rf "$2"
    mkdir -p "$2"
    # shellcheck disable=SC2086 # the slices are paths without spaces
    lipo -create -output "$2/sesame" $slices
    archs=$(lipo -archs "$2/sesame")
    [ "$archs" = "x86_64 arm64" ] || {
        echo "release: $2/sesame holds '$archs', not 'x86_64 arm64'" >&2
        exit 1
    }
    version=$("$2/sesame" --version | sed 's/^sesame //')
    [ -z "$1" ] || [ "$version" = "$1" ] || {
        echo "release: $2/sesame --version says 'sesame $version', not 'sesame $1'" >&2
        exit 1
    }
    cat >"$2/sesame.rb" <<FORMULA
class Sesame < Formula$audience
  desc "$desc"
  homepage "$REPO"
  url "@URL@"
  sha256 "@SHA256@"
  version "$version"

  depends_on :macos

  def install
    bin.install "sesame"
  end

  test do
    assert_equal "sesame #{version}", shell_output("#{bin}/sesame --version").strip
  end
end
FORMULA
    # A syntax check needs no gem: ruby -c without them spends 0.007s of CPU, not 0.04s.
    ruby --disable-gems -c "$2/sesame.rb" >/dev/null
}

# push_tag <tag>: origin has <tag> on HEAD. factorium's own tag step tags
# HEAD after the cut and fails on a tag origin already holds, so a tag this
# cut pushed is taken away again when the cut ends (end_cut), but on a TERM that
# leaves its run (stopped). $pushed is set before the push, as TERM may come as
# it ends.
push_tag() {
    head=$(git rev-parse HEAD)
    # An annotated tag's peeled line (^{}) comes after it: the last line is the commit.
    there=$(git ls-remote origin "refs/tags/$1" "refs/tags/$1^{}" | tail -n1 | cut -f1)
    if [ -z "$there" ]; then
        pushed=yes
        git push --quiet origin "$head:refs/tags/$1" || {
            pushed=''
            exit 1
        }
    elif [ "$there" != "$head" ]; then
        echo "release: origin's $1 is on $there, not HEAD ($head)" >&2
        exit 1
    fi
}

# latest_run <tag>: the id of the newest run of the tap's release.yml on
# sesame <tag>, or nothing.
latest_run() {
    gh run list -R "$TAP" --workflow release.yml --event workflow_dispatch --limit 50 \
        --json databaseId,displayTitle \
        --jq "[.[] | select(.displayTitle == \"sesame $1\") | .databaseId] | max // empty"
}

# run_jobs <run>: the run's jobs, a line each: its id and how it went: `skipped`,
# `unstarted` (GitHub gave it no runner, and it ran no step), else the
# conclusion of a job that ran, `null` while it goes on. Nothing when they
# cannot be read in 5 tries.
# Only a read that succeeded is printed: on an HTTP error `gh api` prints the
# error's body on stdout, --jq or not.
run_jobs() {
    for _ in 1 2 3 4 5; do
        jobs=$(gh api "repos/$TAP/actions/runs/$1/jobs" \
            --jq '.jobs[] | "\(.id) \(if .conclusion != "skipped" and (.runner_id // 0) == 0 and .steps == []
                then "unstarted" else .conclusion end)"') && echo "$jobs" && return
        echo "release: the jobs of run $1 could not be read; trying again" >&2
        sleep "${RELEASE_POLL:-5}"
    done
}

# annotations <jobs>: what GitHub says of each job, a line each: the only
# reason there is for a job that never ran, which has no log.
annotations() {
    echo "$1" | while read -r job _; do
        [ -z "$job" ] || gh api "repos/$TAP/check-runs/$job/annotations" \
            --jq '.[] | "release: " + .annotation_level + ": " + .message' </dev/null || true
    done
}

# lacked_runner <jobs>: exit 0 if a job was never given a runner and none that
# ran failed: one that ran is green, or was cancelled with its run's others.
lacked_runner() {
    echo "$1" | grep -q ' unstarted$' &&
        ! echo "$1" | grep -Eqv ' (unstarted|skipped|success|cancelled)$'
}

# awaits_runner <jobs>: exit 0 if a job waits for a runner and each that had one
# is green.
awaits_runner() {
    echo "$1" | grep -q ' unstarted$' &&
        ! echo "$1" | grep -Eqv ' (unstarted|skipped|success)$'
}

# none_failed <jobs>: exit 0 if there are jobs and each is green, goes on or
# waits for a runner.
none_failed() {
    ! echo "$1" | grep -Eqv ' (unstarted|skipped|success|null)$'
}

# in_time: the limit is not up.
in_time() {
    [ $(($(date +%s) - started)) -lt "$limit" ]
}

# dispatch: the tap's release.yml run on $tag, and $run its run, found as the
# newest that is not $before. Asked first, answered after: a call that fails may
# have made the run all the same, which end_cut then looks for.
dispatch() {
    dispatched=asked ended='' run=''
    gh workflow run release.yml -R "$TAP" -f repo=sesame -f "tag=$tag"
    dispatched=yes
    while :; do
        found=$(latest_run "$tag") || {
            echo "release: gh run list failed; trying again" >&2
            found=
        }
        [ -n "$found" ] && [ "$found" != "$before" ] && run=$found && break
        in_time || {
            echo "release: no release.yml run of sesame $tag in $TAP after ${limit}s$lost" >&2
            exit 1
        }
        sleep "${RELEASE_POLL:-5}"
    done
    echo "release: waiting for https://github.com/$TAP/actions/runs/$run"
}

# end_cut, on the cut's exit: a run it asked for that has not completed is
# cancelled first, so no run is left building a tag that is gone; then the
# tag it pushed is taken away.
end_cut() {
    trap '' TERM
    if [ -n "$dispatched" ] && [ -z "$ended" ]; then
        [ -n "$run" ] || run=$(latest_run "$tag") || run=
        if [ -n "$run" ] && [ "$run" != "$before" ]; then
            gh run cancel "$run" -R "$TAP" >/dev/null ||
                echo "release: could not cancel run $run: gh run cancel $run -R $TAP" >&2
        else
            echo "release: no release.yml run of sesame $tag in $TAP found to cancel" >&2
        fi
    fi
    [ "$pushed" != yes ] || git push --quiet origin ":refs/tags/$tag" ||
        echo "release: could not take away origin's $tag: git push origin :refs/tags/$tag" >&2
}

# stopped, on TERM, which factorium sends every process of the cut as its
# limit is up or its daemon stops, KILL 2s later: too short to cancel a run
# and take its tag away. So a run that goes on, or is green, is left with its
# tag, and factorium waits for the version the tag names. With no such run,
# or one asked for that GitHub has not answered, which 2s cannot look for, the
# tag alone is taken away (end_cut).
stopped() {
    trap '' TERM
    if [ "$dispatched" = yes ] && [ "$ended" != red ]; then
        trap - EXIT
        echo "release: stopped: sesame $tag is left to its run, with its tag: https://github.com/$TAP/actions${run:+/runs/$run}" >&2
    fi
    dispatched=''
    exit 143
}

# prepare: the cut up to its tag: a tag goes out only on a commit that builds
# at its version. target/cut/of says which version and commit passed.
prepare() {
    rm -rf target/cut
    build "${tag#v}" "$DIST"
    mkdir -p target/cut
    echo "$tag $(git rev-parse HEAD)" >target/cut/of
    echo "release: sesame $tag is prepared: packaging/release.sh publish $tag tags and publishes it"
}

# publish: the tag, and the tap's run on it. It exits NO_ROOM when the limit is
# up for want of a runner alone: factorium then cuts again by itself
# and tells nobody until its `cut_room_bound`. So nothing that someone must
# mend, or that someone did, may exit so.
publish() {
    [ "$(cat target/cut/of 2>/dev/null)" = "$tag $(git rev-parse HEAD)" ] || {
        echo "release: sesame $tag is not prepared at this commit: packaging/release.sh prepare $tag" >&2
        exit 1
    }
    before=$(latest_run "$tag")
    push_tag "$tag"
    dispatch
    while :; do
        state=$(gh run view "$run" -R "$TAP" --json status,conclusion --jq '.status + " " + .conclusion') || {
            echo "release: gh run view $run failed; trying again" >&2
            state=
        }
        case "$state" in
        "completed success")
            ended=green
            break
            ;;
        completed*)
            ended=red
            code=1
            ran=$(run_jobs "$run")
            annotations "$ran" >&2
            # One that lacked a runner ends in failure: one cancelled in the queue
            # was stopped by someone, and is not run again.
            if [ "$state" = "completed failure" ] && lacked_runner "$ran"; then
                lost="${lost:-; GitHub gave no runner to run} $run"
                if in_time; then
                    echo "release: run $run of sesame $tag ended '$state', a job of it never given a runner: running it again" >&2
                    sleep "${RELEASE_POLL:-15}"
                    before=$run
                    dispatch
                    continue
                fi
                code=$NO_ROOM
            fi
            echo "release: run $run of sesame $tag ended '$state'$lost" >&2
            gh run view "$run" -R "$TAP" --log-failed >&2 || true
            exit "$code"
            ;;
        esac
        in_time || {
            echo "release: run $run of sesame $tag still '$state' after ${limit}s: gh run view $run -R $TAP$lost" >&2
            # Only `queued` and `in_progress` wait for a runner: `waiting` is for
            # someone's approval, `pending` for another run.
            case "$state" in
            queued* | in_progress*)
                ran=$(run_jobs "$run")
                if awaits_runner "$ran"; then
                    echo "release: GitHub gave a job of run $run no runner" >&2
                    exit "$NO_ROOM"
                fi
                # The runs lost before it took the time it needed.
                if [ -n "$lost" ] && none_failed "$ran"; then
                    echo "release: run $run had too little of the limit left after the runs GitHub gave no runner" >&2
                    exit "$NO_ROOM"
                fi
                ;;
            esac
            exit 1
        }
        sleep "${RELEASE_POLL:-15}"
    done
    echo "release: sesame $tag is published ($(($(date +%s) - started))s)"
}

case "${1:-}" in
check-tag)
    [ $# -eq 2 ] || usage
    check_tag "$2"
    exit 0
    ;;
build)
    [ $# -eq 3 ] || usage
    check_tag "$2"
    build "${2#v}" "$3"
    echo "release: built sesame $version, universal, in $3"
    exit 0
    ;;
dry)
    [ $# -eq 1 ] || usage
    build "" "$DIST"
    case "$version" in
    *[!0-9a-z.+]* | *+*+*) dev=no ;;
    [0-9]*.[0-9]*.[0-9]*+[0-9]*.g[0-9a-f]*) dev=yes ;;
    *) dev=no ;;
    esac
    [ "$dev" = yes ] || {
        echo "release: $DIST/sesame --version says '$version', not X.Y.Z+<commits>.g<commit>[.dirty]" >&2
        exit 1
    }
    echo "release: dry ok (sesame $version, universal, $DIST)"
    exit 0
    ;;
prepare | publish | cut) [ $# -eq 2 ] || usage ;;
*) usage ;;
esac
check_tag "$2"
tag=$2
# The limit's start: publish's own, or the whole cut's.
started=$(date +%s)
limit=${RELEASE_WAIT_LIMIT:-2400}
# dispatched: the last dispatch, asked of GitHub or answered yes, empty before
# the first. ended: how the run last dispatched ended, green or red, empty
# while it goes on. lost: what a cut that fails adds to its reason once a run
# had a job never given a runner.
pushed='' dispatched='' ended='' run='' before='' lost=''
trap end_cut EXIT
trap stopped TERM
case "$1" in
prepare) prepare ;;
publish) publish ;;
cut)
    prepare
    publish
    ;;
esac
