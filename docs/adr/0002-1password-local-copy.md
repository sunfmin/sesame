# An encrypted local copy of the 1Password store

Status: superseded by ADR 0004 (reads before a write) and ADR 0006 (the
copy, its sync and its writes). What stands: there is a copy, it holds the
whole store, and it is sealed.

On top of the vault store of ADR 0001. With the vault selected, each
machine keeps a copy of the whole store (clients, tokens, provider fields)
on its disk, sealed; reads come from it, and a call whose token is still
valid reaches 1Password not at all.

## Context

With ADR 0001 alone every `sesame api` / `token` read two items, about a
second each against real 1Password, and the account allows 1000 requests
a day for everything. Agents calling in bursts would wait seconds per call
and spend the day's budget in an afternoon.

A cache of access tokens alone cannot reach 0 calls: resolving the
provider reads the definitions from the vault too. Felix, control session
2026-11-20: 「把整个 DB 缓存下来不就行了吗」, then 「就这样改」. He also
wants no plaintext secret on disk (「不想明文落在盘上」).

## Decision

- **The vault stays the truth; the copy is derived from it.** One vault
  item maps to its rows; the vault layout is ADR 0001's, unchanged, so
  existing vaults work with no migration.
- **Reads come from the copy; writes go through** to the vault, then the
  copy is made what was written.
- **Sealed at rest.** The copy reaches disk only sealed with an AEAD, its
  key derived from the service account token. Whoever lacks the token
  reads nothing; whoever has it can read the vault anyway, so holding the
  long-lived secrets locally widens nothing. A copy that does not open is
  dropped and rebuilt by a sync.

## Considered options

- **SQLCipher.** Rejected: it builds against a crypto library (OpenSSL or
  CommonCrypto), a second C dependency and build path for a database of a
  few kilobytes. Serializing the copy in memory and sealing it with a
  pure-Rust AEAD keeps one build and makes the file atomic.
- **A cache of access tokens alone.** Rejected: still one read per call for
  the definitions (above).
- **Reading through to the vault on a miss, per item.** Rejected: a token
  the copy says is valid is used without asking; asking would cost the call
  the copy exists to save.
- **Syncing on every call** (only the list). Rejected: one request per call
  still burns the daily budget the copy is meant to keep.

## Consequences

- A change on another machine reaches this one only when it syncs (ADR
  0006 says when); until then this machine uses what it has.
