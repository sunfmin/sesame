#!/bin/sh
# sendoff and the tap call build with a version tag and an output directory.
# The gate also runs dry for the development version. The tap fills in the
# formula and signs the universal binary.
set -eu
cd "$(dirname "$0")/.."

# Make rustup available without shadowing a cargo already on PATH.
PATH="$PATH:$HOME/.cargo/bin"
export PATH

REPO=https://github.com/sunfmin/sesame
TARGETS="aarch64-apple-darwin x86_64-apple-darwin"

usage() {
    echo "usage: release.sh build <vX.Y.Z> <outdir> | dry" >&2
    exit 2
}

# toolchain: the toolchain rust-toolchain.toml pins (the one the gate passed)
# with both targets, its own bin first on PATH: a `cargo` ahead of rustup's
# there (Homebrew's) has no Intel target, and rustup's proxy is not enough, as
# the cargo it starts still finds the `rustc` that is first on PATH. Installs
# it and adds a missing target (into ~/.rustup): the Mac that builds a release may have neither.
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

# Read the optional skill's description for the formula's agent lines.
# It can be quoted, unquoted or folded over indented lines.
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

case "${1:-}" in
build)
    [ $# -eq 3 ] || usage
    case "$2" in
    v*[!0-9.]* | v*.*.*.*) usage ;;
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) usage ;;
    esac
    build "${2#v}" "$3"
    echo "release: built sesame $version, universal, in $3"
    ;;
dry)
    [ $# -eq 1 ] || usage
    DIST=${DIST:-dist}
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
    ;;
*) usage ;;
esac
