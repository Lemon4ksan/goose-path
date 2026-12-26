// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import goose_path from "..";

fn bytes_contain(hay: const u8[:], needle: const u8[:]) -> bool {
    guard needle.len > 0 && hay.len >= needle.len else { return false; }
    for i in hay.len - needle.len + 1 {
        let end = i + needle.len;
        guard i >= 0 && end >= i && end <= hay.len else { return false; }
        if hay[i..end] == needle { return true; }
    }
    return false;
}

fn main() {
    var b_out: u8[..256] = [];
    var d_out: u8[>..]   = [];

    // 1. Directory traversal and Windows drive stripping
    assert(goose_path::sanitize_filename("../../etc/passwd", b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "passwd");

    assert(goose_path::sanitize_filename("C:\\Users\\evil\\report.pdf", d_out) == goose_path::Error.Ok);
    assert(d_out[..] == "report.pdf");

    // 2. Windows reserved device names prefixed with '_'
    assert(goose_path::sanitize_filename("C:\\Users\\evil\\CON.txt", b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "_CON.txt");

    assert(goose_path::sanitize_filename("CON .txt", b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "_CON .txt");

    assert(goose_path::sanitize_filename("LPT1", b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "_LPT1");

    assert(goose_path::sanitize_filename("COM\xC2\xB9.log", b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "_COM\xC2\xB9.log");

    // 3. Hidden dotfiles, trailing dots/spaces, forbidden chars, and fallback
    assert(goose_path::sanitize_filename("...", b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "download");

    assert(goose_path::sanitize_filename("C:\\evil\\..\\. ", b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "download");

    assert(goose_path::sanitize_filename(".bashrc", b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "bashrc");

    assert(goose_path::sanitize_filename("  my<bad>:file*?.txt.  ", b_out) == goose_path::Error.Ok);
    assert(b_out[..] == "mybadfile.txt");

    // 4. Extension preservation within 255-byte cap
    var long_name: u8[>..] = [];
    for _ in 260 { long_name.push('a'); }
    long_name.append(".pdf");
    assert(goose_path::sanitize_filename(long_name[..], d_out) == goose_path::Error.Ok);
    assert(d_out.len <= 255);
    assert(goose_path::ends_with_ascii(d_out[..], ".pdf"));

    // 5. Truncated extension strips ADS ':' bytes
    var ads_name: u8[>..] = [];
    for _ in 252 { ads_name.push('a'); }
    ads_name.append(".txt:evil");
    assert(goose_path::sanitize_filename(ads_name[..], d_out) == goose_path::Error.Ok);
    assert(d_out.len <= 255);
    assert(!bytes_contain(d_out[..], ":"));

    // 6. UTF-8 4-byte emoji truncation preserves valid UTF-8 boundary and extension
    var emoji_name: u8[>..] = [];
    for _ in 64 {
        emoji_name.push(0xF0);
        emoji_name.push(0x9F);
        emoji_name.push(0x98);
        emoji_name.push(0x80);
    }
    emoji_name.append(".png");
    assert(goose_path::sanitize_filename(emoji_name[..], b_out) == goose_path::Error.Ok);
    assert(b_out.len <= 255);
    assert(goose_path::ends_with_ascii(b_out[..], ".png"));
    assert((b_out.len - 4) % 4 == 0);

    // 7. Reserved stem with long extension still stays <= 255 bytes
    var long_con: u8[>..] = [];
    long_con.append("CON.");
    for _ in 260 { long_con.push('b'); }
    long_con.append(".zip");
    assert(goose_path::sanitize_filename(long_con[..], b_out) == goose_path::Error.Ok);
    assert(b_out.len > 0 && b_out.len <= 255);
    assert(b_out.len > 0 && b_out[0] == '_');
    assert(goose_path::ends_with_ascii(b_out[..], ".zip"));

    // 8. Destination buffer too small rolls back cleanly
    var tiny: u8[..4] = [];
    assert(goose_path::sanitize_filename("report.pdf", tiny) == goose_path::Error.BufferTooSmall);
    assert(tiny.len == 0);

    // CHECK: download_ok=true
    print("download_ok=true\n");
}
