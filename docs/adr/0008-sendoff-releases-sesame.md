# 8. sendoff releases sesame

Supersedes ADR 0003.

## Context

GitHub can start the tap's workflow even if the caller loses the reply.
Removing the tag then can break the build. The tools that share the tap
need one rule for retries and for removing unpublished tags.

## Decision

Only when the owner asks for a release, run `sendoff plan sesame`.
Review the commits, version and any refusals, then run `sendoff run <plan id>`.
Resume an interrupted release with the same id.

sendoff checks the planned commit, pushes the tag, dispatches the tap's
workflow and waits for it. It verifies the formula, signed archive and
local installation. A published version keeps its tag.

`packaging/release.sh build vX.Y.Z OUT` stamps the tag version through
`SESAME_RELEASE` and writes the universal macOS binary and formula.
It leaves `Cargo.toml` alone and needs no tap token on the host.
The gate checks this build with `sendoff check` and the development
version with `packaging/release.sh dry`.

Invariant: **sesame's build never signs and needs no signing secret.**
The tap's `release` workflow has the binary signed and notarized, and
publishes it. Who signs, and where the keys are, is in
[the tap's README](https://github.com/sunfmin/homebrew-tap/blob/main/.github/workflows/README.md).
