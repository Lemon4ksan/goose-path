# Architecture

`goose-path` separates error/buffer types, segment validation rules, confined path normalization, and download filename sanitization behind an acyclic pure-Goose import graph (`namespace goose_path;`).

## Design principles

1. Freestanding pure Goose: modules import only `std` and sibling `goose_path` modules. There are no `os` calls, no C shims, no external dependencies, and no mutable globals, so `goose-path` builds identically on native targets and `wasm32`.
2. Bounded iterative work stacks: normalization tracks segment offsets in a fixed stack array (`i64[..128]`), rejecting nesting above 128 segments with `Error.NestingTooDeep` without recursion.
3. Caller-owned buffers and transactional rollback: writing functions accept any fixed `u8[..N]` or growable `u8[>..]` buffer via generic overloads (`gp_buf_push`, `gp_buf_append`) and clear `out` via `defer if !committed` on any error.
4. Zero kept bounds checks: every slice and index operation is guarded for bounds-check elimination (`goose check --bce-lines` reports 0 kept BCE).

## Import DAG

- `core/types.goose` -> `std`
- `core/rules.goose` -> `std`, `core.types`
- `core/normalize.goose` -> `std`, `core.types`, `core.rules`
- `core/download.goose` -> `std`, `core.types`, `core.rules`
- `goose_path.goose` -> `std`, `core.types`, `core.rules`, `core.normalize`, `core.download`

See [docs/internals.md](docs/internals.md) for extracted defense and invariant annotations.
