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

## Verification

```sh
just check
just test
```

## License

Apache License 2.0. See [LICENSE](LICENSE).

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
