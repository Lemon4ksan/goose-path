// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import goose_path from "..";

fn main() {
    // 1. POSIX slicers (dirname, basename, extname, ends_with_ascii)
    assert(goose_path::dirname("a/b/c.js") == "a/b");
    assert(goose_path::dirname("/a/b/") == "/a");
    assert(goose_path::dirname("/a") == "/");
    assert(goose_path::dirname("/") == "/");
    assert(goose_path::dirname("file.js") == ".");
    assert(goose_path::dirname("") == ".");

    assert(goose_path::basename("a/b/c.js") == "c.js");
    assert(goose_path::basename("a/b/") == "b");
    assert(goose_path::basename("/") == "/");
    assert(goose_path::basename("") == "");

    assert(goose_path::extname("dir/archive.tar.gz") == ".gz");
    assert(goose_path::extname(".gitignore") == "");
    assert(goose_path::extname("README") == "");
    assert(goose_path::ends_with_ascii("index.html", ".html"));
    assert(!goose_path::ends_with_ascii("hi", ".html"));

    // 2. normalize with both bounded (u8[..N]) and growable (u8[>..]) buffers
    var b_out: u8[..256] = [];
    var d_out: u8[>..]   = [];

    assert(goose_path::normalize("/a/b/../c/./d.js", goose_path::ConfineMode.Strict, 256, b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "/a/c/d.js");

    assert(goose_path::normalize("", goose_path::ConfineMode.Strict, 256, b_out) == goose_path::Error.Ok);
    assert(b_out[..] == ".");

    assert(goose_path::normalize("a/../../b", goose_path::ConfineMode.Strict, 256, b_out) == goose_path::Error.TraversalEscape);
    assert(b_out.len == 0);

    // Regression: "../a/../.." in AllowParent must preserve both leading ".." segments
    assert(goose_path::normalize("../a/../..", goose_path::ConfineMode.AllowParent, 256, d_out) == goose_path::Error.Ok);
    assert(d_out[..] == "../..");

    assert(goose_path::normalize("../a/../b", goose_path::ConfineMode.AllowParent, 256, b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "../b");

    assert(goose_path::normalize("/a/../..", goose_path::ConfineMode.AllowParent, 256, b_out) == goose_path::Error.TraversalEscape);
    assert(goose_path::normalize("C:/evil", goose_path::ConfineMode.Strict, 256, b_out) == goose_path::Error.ForbiddenChar);
    assert(goose_path::normalize("a/b\x00c", goose_path::ConfineMode.Strict, 256, b_out) == goose_path::Error.ControlByte);

    var tiny: u8[..4] = [];
    assert(goose_path::normalize("alpha/beta", goose_path::ConfineMode.Strict, 256, tiny) == goose_path::Error.BufferTooSmall);
    assert(tiny.len == 0);

    // 3. Manifest asset normalization with query and fragment spans
    let raw1: const u8[:] = "/options/index.html#settings";
    let p1, e1 = goose_path::normalize_asset(raw1, 256, b_out);
    assert(e1 == goose_path::Error.Ok);
    assert(b_out[..] == "options/index.html");
    assert(goose_path::span_slice(raw1, p1.frag) == "settings");
    assert(p1.query.len == 0);

    let raw2: const u8[:] = "./popup/../ui/./panel.html?tab=1#top";
    let p2, e2 = goose_path::normalize_asset(raw2, 256, d_out);
    assert(e2 == goose_path::Error.Ok);
    assert(d_out[..] == "ui/panel.html");
    assert(goose_path::span_slice(raw2, p2.query) == "tab=1");
    assert(goose_path::span_slice(raw2, p2.frag) == "top");

    let _, e_esc = goose_path::normalize_asset("a/../../secret.js", 256, b_out);
    assert(e_esc == goose_path::Error.TraversalEscape);
    let _, e_ads = goose_path::normalize_asset("a/b:stream", 256, b_out);
    assert(e_ads == goose_path::Error.ForbiddenChar);
    let _, e_res = goose_path::normalize_asset("/sub/PRN.html", 256, b_out);
    assert(e_res == goose_path::Error.ReservedName);
    let _, e_empty = goose_path::normalize_asset("/#onlyfrag", 256, b_out);
    assert(e_empty == goose_path::Error.InvalidPath);
    let _, e_ctrl = goose_path::normalize_asset("index.html?x=\x07", 256, b_out);
    assert(e_ctrl == goose_path::Error.ControlByte);

    // 4. Relative import resolution
    assert(goose_path::normalize_import("background/init.js", "../common/utils.js", 256, b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "common/utils.js");
    assert(goose_path::normalize_import("background/init.js", "../../etc/passwd", 256, b_out) == goose_path::Error.TraversalEscape);
    assert(b_out.len == 0);
    assert(goose_path::normalize_import("a/b/c.js", "/shared/lib.js", 256, d_out) == goose_path::Error.Ok);
    assert(d_out[..] == "shared/lib.js");

    // 5. Confined symlink resolution
    assert(goose_path::resolve_confined_link("lib/sub", "../util.js", 256, b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "lib/util.js");
    assert(goose_path::resolve_confined_link("", "util.js", 256, b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "util.js");
    assert(goose_path::resolve_confined_link("lib", "../../etc/passwd", 256, b_out) == goose_path::Error.TraversalEscape);
    assert(goose_path::resolve_confined_link("lib", "/etc/passwd", 256, b_out) == goose_path::Error.InvalidPath);
    assert(goose_path::resolve_confined_link("/abs", "util.js", 256, b_out) == goose_path::Error.InvalidPath);
    assert(goose_path::resolve_confined_link("lib", "../CON.txt", 256, d_out) == goose_path::Error.ReservedName);
    assert(goose_path::resolve_confined_link("lib", "sub\\file.js", 256, d_out) == goose_path::Error.ForbiddenChar);

    // 6. Nesting depth cap (> 128 segments rejected iteratively)
    var deep: u8[>..] = [];
    for _ in 129 {
        deep.append("a/");
    }
    deep.append("end");
    assert(goose_path::normalize_confined(deep[..], 1024, d_out) == goose_path::Error.NestingTooDeep);

    // CHECK: normalize_ok=true
    print("normalize_ok=true\n");
}
