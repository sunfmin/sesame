# 7. No `changes`: what sesame keeps has two stores, and one has no transaction

## Context

agent-cli's rule `changes` (`agent-cli help database`, read at 0.1.65) has
each write to a tool's store append what it changed to the runtime's table
`changes`, in the write's own transaction, and a command `changes` answer
them from a cursor on. `agent-cli.toml` says `db`, since sesame keeps
`sesame.db`, so `agent-cli doctor` asks sesame for it.

sesame keeps the same things in either of two stores (ADR 0001): `sesame.db`,
or a 1Password vault. The vault has no transaction to append in, and other
machines and the person, in 1Password's own app, write it too.

## Decision

sesame mounts no `changes` and its writes append none: a `[[departure]]` in
`agent-cli.toml`. Where a login stands is read whole: `sesame providers`, or
`sesame token --json` with its expiry. The vault's history is 1Password's.
Decided by a factorium worker for Felix, 2026-12-09.

## Considered options

- **`changes` on `sesame.db` alone**: the command would answer on one store
  and refuse on the other, and callers are not to know which is in use.
- **A table beside the vault's Copy**: it would hold this machine's writes
  and miss everyone else's, the ones a follower waits for.
- **The runtime's store for `sesame.db`**: it journals in WAL, where
  `sesame.db` keeps the rollback journal, which takes the file's 0600; and
  almost all a row holds is a secret, masked in `from` and `to`.
- **Neither: chosen.** Nothing follows sesame's store today.

## Consequences

- The departure silences all of `changes`: also a later write to `sesame.db`
  that commits without appending.
- Undo: mount `changes`, append in each write of the SQLite store, say what
  it answers on a vault, and delete the `[[departure]]`.
