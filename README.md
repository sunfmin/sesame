# sesame

Sign in to SaaS APIs that have no CLI of their own, from the terminal, and call
their REST APIs with the stored token.

```sh
sesame providers                             # where you stand with each provider
sesame setup google                          # first time: how to register the OAuth app
sesame client google --client-id <id>        # once: the OAuth app (secret is prompted)
sesame login drive                           # opens Google's OAuth page
sesame api drive /files                      # refreshed when it expires
sesame login github                          # no setup: built-in client, device flow
sesame api github /graphql -d '{"query":"{ viewer { login } }"}'
curl -H "Authorization: Bearer $(sesame token jira)" ...
sesame logout jira                           # forgets the local token only
```

The manual is the binary's help: `sesame --help` first, `sesame <command>
--help` for one command, `sesame help all` for all of it.

## What it keeps where

- **Providers** (one OAuth login and token each) and their **services** (one
  API each): the built-ins in `crates/sesame-service/src/providers/built_in.rs`;
  every field a provider has, its flag and its help, in the field table,
  `crates/sesame-service/src/providers/fields.rs`. Yours are stored with `sesame provider add`/`set`;
  there is no config file.
- **Clients, tokens and your provider fields**: in plaintext in
  `~/.config/sesame/sesame.db` (`$SESAME_CONFIG_DIR` when set), 0600 in a 0700
  directory, so keep it out of dotfiles and synced folders. Or, opted in by the
  environment, in a 1Password vault: `sesame help 1password-vault`, which
  says when sesame reaches 1Password. The decisions behind the vault store
  are ADRs 0001, 0002, 0004 and 0006 in `docs/adr/`.
- **The manual**: written where each fact lives, assembled by
  [agent-help](https://github.com/sunfmin/agent-cli): a command's doc comment
  on its clap variant in `src/lib.rs`, a topic in `src/help/<topic>.md`
  registered in `src/help.rs`. `skills/sesame/SKILL.md` sends an agent to
  `sesame --help`.

## Development

`./gate.sh` runs fmt, Flux, docfit, clippy, the tests and truefit.
It checks the development build with `packaging/release.sh dry` and the
release build and formula offline with `sendoff check`.

The tests reach 1Password only through a stand-in Core
(`crates/sesame-service/src/store/vault/stand_in.rs`); `tests/e2e.rs` runs the whole flow against a
fake provider on 127.0.0.1.
What each command spends of 1Password's reads and writes is
`docs/budget.md`, generated from the stand-in by `tests/budget.rs`;
`scripts/e2e.sh` measures the same commands on the vault `sesame-scratch`
(outside the gate: it needs the network and the optokens Profile
`sesame-scratch`).

Only when the owner asks for a release, run `sendoff plan sesame`. Review
the commits, version and any refusals, then run `sendoff run <plan id>`
(ADR 0008).
