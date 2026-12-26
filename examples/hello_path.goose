// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

import std;
import goose_path from "..";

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

    print(out[..], " ", link[..], " ", fname[..], "\n");
}
