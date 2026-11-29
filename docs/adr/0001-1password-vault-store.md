# A 1Password vault as an opt-in store, selected by the environment

Status: the `op` part superseded by ADR 0004 (opcore); reads by ADR 0002.

With `SESAME_1PASSWORD_VAULT=<vault>` set, sesame keeps everything
`sesame.db` holds in that 1Password vault, as a service account. Unset,
`sesame.db` as before.

## Context

Felix, 2026-11-20 (control session): 「不想明文落在盘上，也想其他机器也能直接用」,
then 「存在 One Password，做成可选的」. `sesame.db` is plaintext on one disk.
The account's budget is small: 1000 requests a day for the whole account
(mytokens ADR 0022).

## Decision

- **The switch is the environment**, not a config file or a flag. A machine
  opts in by what it is given, the same way it gets the service account
  token; a config file would be a second home for the choice, on the disk
  this keeps clean.
  Named but unusable (no token, no `op`, a vault the account cannot read) is an error naming what is missing; never a silent `sesame.db`.
- **Items.** `sesame.<provider>`: the provider's client and token, so two machines writing different providers never overwrite each other.
  `sesame-providers`: every provider's fields, in one item, because
  resolving any name needs every provider's fields: one read, not one per
  provider. Definitions change only by a person's command, so a lost update
  between two machines editing them at the same moment is accepted.
- **Budget.** An item is read at most once per process; taking the local lock forgets what was read, so a read-then-write sees the other process's write.
  A write happens only when what sesame keeps in the item changed, and a write is one `create`/`edit`/`delete` with the whole item.
- **Refresh.** A lock file in the config dir (`sesame.lock`) serializes
  read–refresh–write on one machine. Across machines there is no lock: a
  provider whose refresh token rotates is refreshed by one machine, the
  others are handed tokens (`SESAME_TOKEN_<NAME>`).
- **Not a mytokens vault**: mytokens' two-way sync rewrites items it did
  not make.

## Considered options

- **A config file or a `sesame store` command.** Rejected: see above.
- **Encrypting `sesame.db`.** Rejected: does not share logins between machines.
- **Everything in one item.** Rejected: two machines refreshing different
  providers would overwrite each other.
- **Provider fields in each provider's item.** Rejected: every command would
  read every item.
