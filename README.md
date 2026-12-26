# goose-path

<p>
  <a href="https://github.com/Lemon4ksan/goose-path/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-path/ci.yml?branch=main&style=flat-square" alt="CI"></a>
  <a href="https://github.com/Lemon4ksan/goose-path/releases"><img src="https://img.shields.io/github/v/release/Lemon4ksan/goose-path?style=flat-square" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square" alt="License"></a>
  <a href="https://github.com/aardappel/goose"><img src="https://img.shields.io/badge/goose-v2026.5+-1f2328.svg?style=flat-square" alt="Goose"></a>
</p>

Pure-Goose Sans-IO path confinement, normalization, symlink resolution, Windows reserved-name/ADS validation, and download filename sanitization (`namespace goose_path;`, `std`-only, `wasm32`-clean) for [Goose](https://github.com/aardappel/goose).

## Quick start

```goose
import std;
import goose_path from "github.com/Lemon4ksan/goose-path@v0.1.0";

fn main() {
    var out: u8[..256] = [];
    let parts, err = goose_path::normalize_asset(
        "/popup/../ui/./panel.html?tab=1#top",
        256,
        out,
    );
    assert(err == goose_path::Error.Ok);
    assert(out[..] == "ui/panel.html");
    assert(goose_path::span_slice("/popup/../ui/./panel.html?tab=1#top", parts.query) == "tab=1");

    var link: u8[..256] = [];
    assert(goose_path::resolve_confined_link("lib/sub", "../util.js", 256, link) == goose_path::Error.Ok);
    assert(link[..] == "lib/util.js");

    var fname: u8[..256] = [];
    assert(goose_path::sanitize_filename("C:\\Users\\evil\\CON.txt", fname) == goose_path::Error.Ok);
    assert(fname[..] == "_CON.txt");
}
```

## Features and layout

- Cross-platform segment and path rules (`core/rules.goose`): Windows DOS reserved device detection (`is_windows_reserved` covering `CON`, `PRN`, `AUX`, `NUL`, `CLOCK$`, `COM1`..`COM9`, `LPT1`..`LPT9`, and UTF-8 superscript `COM¹`..`LPT³`), NTFS ADS colon and forbidden-character checks, trailing dot/space checks, POSIX entry checks (`is_valid_entry_name`, `is_safe_posix_rel`), strict VFS checks (`is_valid_segment`, `is_safe_rel`), and `validate_out_vfs`.
- Confined normalization and resolution (`core/normalize.goose`): `normalize` (`ConfineMode.Strict` and `ConfineMode.AllowParent`), `normalize_confined`, `normalize_asset` with zero-copy `?query` / `#fragment` spans, `normalize_import`, `resolve_confined_link`, and POSIX slicers (`dirname`, `basename`, `extname`, `ends_with_ascii`).
- Download filename sanitization (`core/download.goose`): `sanitize_filename` strips directory separators, control and Windows-forbidden bytes, leading/trailing dots and spaces, preserves extensions on valid UTF-8 boundaries within the 255-byte component cap, and prefixes reserved Windows stems with `_`.
- Zero-allocation bounded output support (`core/types.goose`): `Error`, `error_name`, `ConfineMode`, `StrSpan`, `AssetParts`; every writing function accepts either fixed caller buffers (`u8[..N]`) or growable buffers (`u8[>..]`) and rolls back on failure.

## Performance

Measured on AMD Ryzen 5 5500U with Radeon Graphics (Windows 10, `goose v2026.6-56-g5050acc1` + `clutch 0.1.0` at `-O2`, pure Goose, 0 C shims; median of 11 rounds via `just bench`):

| Workload | Avg input | Median latency | Throughput | Rate |
|---|---:|---:|---:|---:|
| `is_safe_rel_batch` | 34 B | 41.34 ns/op | 840 MB/s | 24.19 Mops/s |
| `normalize_confined_clean` | 34 B | 47.97 ns/op | 724 MB/s | 20.84 Mops/s |
| `normalize_confined_dirty` | 30 B | 100.69 ns/op | 301 MB/s | 9.93 Mops/s |
| `normalize_asset` | 30 B | 78.75 ns/op | 388 MB/s | 12.70 Mops/s |
| `is_windows_reserved` | 12 B | 2.81 ns/op | 4,265 MB/s | 355.49 Mops/s |
| `sanitize_filename` | 30 B | 29.32 ns/op | 1,027 MB/s | 34.10 Mops/s |
| `dirname_basename_extname` | 34 B | 21.49 ns/op | 1,616 MB/s | 46.53 Mops/s |

Compiler invariants (`just check`): `0 kept BCE` (930/930 checks elided across `goose_path.goose`, `examples/hello_path.goose`, `bench/bench_path.goose`, and all 3 test suites via `goose check --bce-lines`), and `0 data stacks + 0 global stacks = 0 regions` on `goose_path.goose` (`goose check --stacks`).

Reproduce locally:

```sh
just bench
```

## Verification

```sh
just check
just test
just bench
```

## License

Apache License 2.0. See [LICENSE](LICENSE).

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
