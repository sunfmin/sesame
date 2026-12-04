# 7. `provider add` and `set` take a flag per field, past agent-help's bound

## Context

agent-help at 270dd42 (its decision record 19) has `check` refuse a command
with more than `MAX_OPTIONS`, 9, options of its own. `provider add` and
`provider set` take one flag per field of a provider definition, 31, each
generated from the field table (`src/providers/fields.rs`), the one home of
each field's flag, type and help. The bound was measured on agent-cli and
usales, not sesame.

## Decision

Take the bump and keep `check` whole for every other command;
`the_manual_is_whole` passes over exactly `TooManyOptions` for `sesame
provider add` and `sesame provider set`. Whether a record's fields as flags
count against the bound, or how a tool declares that it keeps the rule
otherwise, is agent-cli's to decide: filed there.

## Considered Options

- **Reshape `add` and `set` now** (a JSON definition on stdin, or a command
  per field): a change to sesame's interface, its `discover` drafts, its
  guide and its tests, larger than a pin bump and before agent-cli has said
  whether field flags are what the bound is for.
- **Stay on the old pin**: every later agent-cli landing waits on it.

## Consequences

When agent-cli settles it, this record and the test's exception go, one way
or the other.
