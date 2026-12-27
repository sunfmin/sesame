# sesame

Sign in to SaaS APIs that have no CLI of their own and call their REST APIs
with the stored token. See `README.md`.

One director coordinates the work with `ringmaster` in one directory on one
branch. Follow the `slimfit next` loop. When a change needs mutants, the
director uses `ringmaster start` for a second agent to pick them from
`slimfit check --mutants` (`slimfit help picker`).

The director runs `./gate.sh` once on the committed work and pushes the
default branch directly when it passes. Keep work for later in GitHub issues.

Only when the owner asks for a release, run `sendoff plan sesame`.
Review the plan, then run `sendoff run <plan id>` (ADR 0008).
