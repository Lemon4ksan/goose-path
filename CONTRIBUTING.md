# Contributing to goose-path

This document covers architectural invariants, repository layout, and testing
workflows for `goose-path`.

## Architectural invariants

`goose-path` is a pure-Goose Sans-IO path safety library written in
[Goose](https://github.com/aardappel/goose). Contributions must follow four
rules:

1. Keep `goose_path.goose` and `core/*.goose` `std`-only with zero C shims, zero
   `os` imports, and zero mutable globals.
2. Never recurse on untrusted path inputs. Keep segment stacks bounded
   (`i64[..128]`) and return explicit `Error` codes on all rejections.
3. Preserve zero kept bounds checks (`goose check --bce-lines`) and G-CRAP
   complexity at or below `25.0`.
4. Avoid generic global UFCS method names (such as `try_push`) to prevent symbol
   collisions in downstream packages.

## Prerequisites

- Goose compiler `v2026.5+` on `PATH`.
- `goose-lit` for running LIT suites and G-CRAP gates.
- Python 3.12+ for `tools/licensing.py` and `tools/logbook.py`.
- `just` (optional) for running recipes from [`Justfile`](Justfile).

## Development and testing workflow

```bash
just fmt
just lint
just check
just test
```

## Pull request checklist

- [ ] `just check` and `just test` pass with zero kept BCE.
- [ ] `just fmt-check`, `just license-check`, and `just lint` pass.
- [ ] New defenses or bug fixes include a regression case in `tests/`.
- [ ] Commit messages follow Conventional Commits (`feat:`, `fix:`, `refactor:`,
  `test:`, `chore:`).
