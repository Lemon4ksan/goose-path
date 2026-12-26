// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import goose_path from "..";

fn main() {
    // 1. Windows DOS reserved device names (classic, extensions, trailing spaces/dots, superscripts)
    assert(goose_path::is_windows_reserved("CON"));
    assert(goose_path::is_windows_reserved("con.txt"));
    assert(goose_path::is_windows_reserved("CON .txt"));
    assert(goose_path::is_windows_reserved("Nul "));
    assert(goose_path::is_windows_reserved("NUL."));
    assert(goose_path::is_windows_reserved("prn.tar.gz"));
    assert(goose_path::is_windows_reserved("AUX"));
    assert(goose_path::is_windows_reserved("CLOCK$"));
    assert(goose_path::is_windows_reserved("COM1"));
    assert(goose_path::is_windows_reserved("LPT9.json"));
    assert(goose_path::is_windows_reserved("COM\xC2\xB9"));
    assert(goose_path::is_windows_reserved("lpt\xC2\xB3.log"));
    assert(goose_path::is_windows_reserved("CLOCK$ .txt"));
    assert(goose_path::is_windows_reserved("COM1 .log"));
    assert(!goose_path::is_windows_reserved("COM0"));
    assert(!goose_path::is_windows_reserved("LPT0"));
    assert(!goose_path::is_windows_reserved("CON x.txt"));
    assert(!goose_path::is_windows_reserved("CLOCK$x"));
    assert(!goose_path::is_windows_reserved("COM1x"));
    assert(!goose_path::is_windows_reserved("COM\xC2\xB9x"));
    assert(!goose_path::is_windows_reserved("console.js"));
    assert(!goose_path::is_windows_reserved(""));
    assert(!goose_path::is_windows_reserved("..."));
    assert(!goose_path::is_windows_reserved(" CON"));

    // 1b. Byte classification and single-segment helpers
    assert(goose_path::is_control_byte(0x00));
    assert(goose_path::is_control_byte(0x1F));
    assert(goose_path::is_control_byte(0x7F));
    assert(!goose_path::is_control_byte(' '));
    assert(!goose_path::is_control_byte('a'));
    assert(goose_path::is_windows_forbidden_char(':'));
    assert(goose_path::is_windows_forbidden_char('*'));
    assert(goose_path::is_windows_forbidden_char('?'));
    assert(goose_path::is_windows_forbidden_char('\\'));
    assert(!goose_path::is_windows_forbidden_char('_'));
    assert(goose_path::is_valid_segment("background.js", 256));
    assert(goose_path::is_valid_segment("abcdefghijklmno.js", 256));
    assert(!goose_path::is_valid_segment("..", 256));
    assert(!goose_path::is_valid_segment("abcdefgh:bad", 256));
    assert(!goose_path::is_valid_segment("CON.txt", 256));

    // 2. POSIX entry names (repluma contract)
    assert(goose_path::is_valid_entry_name("main.js", 256));
    assert(goose_path::is_valid_entry_name("2026-01-01T12:00:00Z.log", 256));
    assert(!goose_path::is_valid_entry_name("", 256));
    assert(!goose_path::is_valid_entry_name(".", 256));
    assert(!goose_path::is_valid_entry_name("..", 256));
    assert(!goose_path::is_valid_entry_name("a/b", 256));
    assert(!goose_path::is_valid_entry_name("a\\b", 256));
    assert(!goose_path::is_valid_entry_name("a\x00b", 256));
    assert(!goose_path::is_valid_entry_name("C:", 256));
    assert(!goose_path::is_valid_entry_name("d:foo", 256));
    assert(!goose_path::is_valid_entry_name("toolong", 4));

    assert(goose_path::is_safe_posix_rel("app/src/main.js", 256));
    assert(!goose_path::is_safe_posix_rel("/abs/file.js", 256));
    assert(!goose_path::is_safe_posix_rel("../etc/passwd", 256));
    assert(!goose_path::is_safe_posix_rel("a//b.js", 256));
    assert(!goose_path::is_safe_posix_rel("a/C:/b.js", 256));

    // 3. Strict cross-platform VFS paths (pinion contract)
    assert(goose_path::is_safe_rel("js/background.js", 256));
    assert(goose_path::is_safe_rel(".gitignore", 256));
    assert(!goose_path::is_safe_rel("/abs/file.js", 256));
    assert(!goose_path::is_safe_rel("../escape.js", 256));
    assert(!goose_path::is_safe_rel("a\\b.js", 256));
    assert(!goose_path::is_safe_rel("a/file:ads", 256));
    assert(!goose_path::is_safe_rel("a/CON.txt", 256));
    assert(!goose_path::is_safe_rel("a/bad\x01.js", 256));
    assert(!goose_path::is_safe_rel("a/bad\x7F.js", 256));
    // SWAR 8-byte chunk boundary checks (bad bytes at offsets 7, 8, 15, 16)
    assert(goose_path::is_safe_rel("abcdefgh/ijklmnop/qrstuvwx.js", 256));
    assert(!goose_path::is_safe_rel("abcdefg:h/file.js", 256));
    assert(!goose_path::is_safe_rel("abcdefgh:i/file.js", 256));
    assert(!goose_path::is_safe_rel("abcdefghijklmno\x7Fp/file.js", 256));
    assert(!goose_path::is_safe_rel("abcdefghijklmnop\\q/file.js", 256));
    assert(goose_path::is_safe_rel("dir/\xD0\xBF\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82.txt", 256));

    // 4. OutVfs strict host-write path validation
    assert(goose_path::validate_out_vfs("reports/2026/items.jsonl", 256) == goose_path::Error.Ok);
    assert(goose_path::validate_out_vfs("../escape.json", 256) == goose_path::Error.TraversalEscape);
    assert(goose_path::validate_out_vfs("/leading.json", 256) == goose_path::Error.InvalidPath);
    assert(goose_path::validate_out_vfs("trailing/", 256) == goose_path::Error.InvalidPath);
    assert(goose_path::validate_out_vfs("a//b.json", 256) == goose_path::Error.InvalidPath);
    assert(goose_path::validate_out_vfs("dir/file.txt:Zone.Identifier", 256) == goose_path::Error.ForbiddenChar);
    assert(goose_path::validate_out_vfs("dir/bad*name.json", 256) == goose_path::Error.ForbiddenChar);
    assert(goose_path::validate_out_vfs("dir/ctrl\x1F.json", 256) == goose_path::Error.ControlByte);
    assert(goose_path::validate_out_vfs("dir/aux.json", 256) == goose_path::Error.ReservedName);
    assert(goose_path::validate_out_vfs("dir/trailing.", 256) == goose_path::Error.TrailingDotOrSpace);
    assert(goose_path::validate_out_vfs("dir/trailing ", 256) == goose_path::Error.TrailingDotOrSpace);
    assert(goose_path::validate_out_vfs("a/b/c", 3) == goose_path::Error.PathTooLong);

    assert(goose_path::error_name(goose_path::Error.Ok) == "Ok");
    assert(goose_path::error_name(goose_path::Error.TraversalEscape) == "TraversalEscape");
    assert(goose_path::error_name(goose_path::Error.TrailingDotOrSpace) == "TrailingDotOrSpace");

    // CHECK: rules_ok=true
    print("rules_ok=true\n");
}
