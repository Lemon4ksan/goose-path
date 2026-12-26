// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Cross-platform download filename sanitization with UTF-8 boundary capping and extension preservation.
namespace goose_path;

import std;

import .types;
import .rules;

// Trims `s` to at most `max_bytes` bytes without splitting a multi-byte UTF-8 codepoint.
//
// Example:
//   trim_utf8_cap("hello", 3) -> 3
checkfree fn trim_utf8_cap(s: const u8[:], max_bytes: i64) -> i64 {
    guard max_bytes > 0 else { return 0; }
    if s.len <= max_bytes { return s.len; }
    var lim = max_bytes;
    while lim > 0 && lim < s.len && (s[lim] & 0xC0) == 0x80 {
        lim = lim - 1;
    }
    return lim;
}

checkfree fn extract_raw_basename(raw: const u8[:]) -> const u8[:] {
    var last_sep: i64 = -1;
    for i in raw.len {
        if raw[i] == '/' || raw[i] == '\\' {
            last_sep = i;
        }
    }
    if last_sep >= 0 {
        let start = last_sep + 1;
        guard start >= 0 && start <= raw.len else { return ""; }
        return raw[start..];
    }
    return raw;
}

checkfree fn preserve_truncated_ext(base: const u8[:], clean: u8[..256]&) {
    var last_dot: i64 = -1;
    for i in base.len {
        if base[i] == '.' {
            last_dot = i;
        }
    }
    guard last_dot > 0 && last_dot < base.len && base.len - last_dot <= 16 else { return; }
    var ext_clean: u8[..16] = [];
    let tail = base[last_dot..];
    for b in tail {
        if ext_clean.len < 16 && !is_windows_forbidden_char(b) {
            ext_clean.push(b);
        }
    }
    guard ext_clean.len > 1 else { return; }
    let keep = trim_utf8_cap(clean[..], 254 - ext_clean.len);
    gp_buf_truncate(clean, keep);
    if clean.len + ext_clean.len <= MAX_FILENAME_BYTES {
        clean.append(ext_clean[..]);
    }
}

checkfree fn filter_download_chars(base: const u8[:], clean: u8[..256]&) {
    var truncated = false;
    for b in base {
        if clean.len >= MAX_FILENAME_BYTES {
            truncated = true;
            break;
        }
        if !is_windows_forbidden_char(b) {
            clean.push(b);
        }
    }
    let valid_len = trim_utf8_cap(clean[..], 254);
    gp_buf_truncate(clean, valid_len);
    if truncated {
        preserve_truncated_ext(base, clean);
    }
}

// Defense(hidden-dotfile): Strips leading and trailing dots and spaces from sanitized download basenames.
// Cost: crafted downloads could create hidden dotfiles like ".bashrc" on POSIX or trigger trailing-dot stripping on Windows.
checkfree fn trim_dots_and_spaces(buf: const u8[:]) -> const u8[:] {
    var s: i64 = 0;
    var e = buf.len;
    while s < e && s < buf.len && (buf[s] == ' ' || buf[s] == '.') {
        s = s + 1;
    }
    while e > s && e <= buf.len && (buf[e - 1] == ' ' || buf[e - 1] == '.') {
        e = e - 1;
    }
    guard s >= 0 && s <= e && e <= buf.len else { return ""; }
    return buf[s..e];
}

// Sanitizes an untrusted filename for local download storage.
// Strips directory prefixes, control/Windows-forbidden chars, leading/trailing dots and spaces,
// preserves file extensions within the 255-byte cap on UTF-8 boundaries, and prefixes Windows
// reserved device stems (`CON`, `PRN`, `LPT1`, etc.) with `_`. Falls back to `"download"`.
//
// Example:
//   "../../CON.txt" -> "_CON.txt"
//   "C:\\evil\\..\\. " -> "download"
fn sanitize_filename<B>(raw: const u8[:], out: B&) -> Error {
    if out.len > 0 { out.clear(); }
    var committed = false;
    defer if !committed { out.clear(); };

    let base = extract_raw_basename(raw);
    var clean: u8[..256] = [];
    filter_download_chars(base, clean);
    let trimmed = trim_dots_and_spaces(clean[..]);
    if trimmed.len == 0 || trimmed == "." || trimmed == ".." {
        guard gp_buf_append(out, "download") else { return Error.BufferTooSmall; }
        committed = true;
        return Error.Ok;
    }
    if is_windows_reserved(trimmed) {
        guard gp_buf_push(out, '_') else { return Error.BufferTooSmall; }
    }
    guard gp_buf_append(out, trimmed) else { return Error.BufferTooSmall; }
    committed = true;
    return Error.Ok;
}
