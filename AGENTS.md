# Agent notes for goose-path

Standalone pure-Goose Sans-IO path confinement, normalization, symlink
resolution, and download filename sanitization library (`namespace goose_path;`).

## Layout and build config

- `goose_path.goose` (`namespace goose_path;`): re-exports `core/types.goose`,
  `core/rules.goose`, `core/normalize.goose`, `core/download.goose`.
- `goose_path.build`: `exclude = ["scratch", "vendor", "tools", "bench"];`.
- `.litconfig`: `exclude = vendor/, tools/, examples/, .gemini/`,
  `ceiling = 25.0`, `bce = true`.
- `tools/licensing.py`, `tools/logbook.py`.

## Package invariants

- Keep `goose_path.goose` and `core/*.goose` strictly `std`-only (no C shims,
  no `os` imports, no external deps, no mutable globals, no heap data stacks) so
  native and freestanding `wasm32` builds stay clean.
- Keep `goose check --bce-lines` at 0 kept BCE across package modules, examples,
  and tests.
- Keep all writing APIs generic over fixed (`u8[..N]`) and growable (`u8[>..]`)
  buffers with `defer if !committed { out.clear(); }` rollback on error.
- Avoid global UFCS extensions (such as `try_push`) to prevent collisions with
  downstream packages.

## Verification commands

- `just fmt` / `just fmt-check` (`goose format --check .`)
- `just license-check` (`python tools/licensing.py --check`)
- `just logbook` / `just logbook-check` (`python tools/logbook.py --check`)
- `just lint` (`logbook-check`, `fmt-check`, `license-check`, and `ruff` when available)
- `just check` (`goose check --stacks --stats --bce-lines`, `goose-lit check .`)
- `just test` (`goose-lit tests`, `goose-lit gate . 25`, `goose-lit crap . --threshold 25.0`)

## Logbook contract

- Tags in `.goose` files outside excluded directories follow:
  - `// Defense(<class>): <reason >= 15 chars> Cost: <impact >= 15 chars>`
  - `// Invariant(<ref>): <reason >= 15 chars> Cost: <impact >= 15 chars>`
  - `// Quirk(<peer/OS>): <reason >= 15 chars> Cost: <impact >= 15 chars>`
- Run `python tools/logbook.py` to regenerate LF-only `docs/internals.md`.
