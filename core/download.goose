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
    let n = s.len;
    guard max_bytes > 0 else { return 0; }
    if n <= max_bytes { return n; }
    var lim = max_bytes;
    while lim > 0 && lim < n && (s[lim] & 0xC0) == 0x80 {
        lim -= 1;
    }
    return lim;
}

checkfree fn extract_raw_basename(raw: const u8[:]) -> const u8[:] {
    let n = raw.len;
    var i = n;
    while i > 0 {
        let prev = i - 1;
        if (PATH_CHAR_LUT[raw[prev]] & CH_SEP) != 0 {
            let start = prev + 1;
            guard start >= 0 && start <= n else { return ""; }
            return raw[start..];
        }
        i = prev;
    }
    return raw;
}

checkfree fn preserve_truncated_ext(base: const u8[:], clean: u8[..256]&) {
    let n = base.len;
    let last_dot = gp_rfind_byte_swar(base, n, '.');
    guard last_dot > 0 && last_dot < n && n - last_dot <= 16 else { return; }
    var ext_clean: u8[..16] = [];
    let tail = base[last_dot..];
    for b in tail {
        if ext_clean.len < 16 && (PATH_CHAR_LUT[b] & CH_WIN_FORBIDDEN) == 0 {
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
        if (PATH_CHAR_LUT[b] & CH_WIN_FORBIDDEN) == 0 {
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
    let n = buf.len;
    var s: i64 = 0;
    var e = n;
    while s >= 0 && s < e && s < n && (PATH_CHAR_LUT[buf[s]] & CH_DOT_OR_SPACE) != 0 {
        s += 1;
    }
    while e > s && e <= n && (PATH_CHAR_LUT[buf[e - 1]] & CH_DOT_OR_SPACE) != 0 {
        e -= 1;
    }
    guard s >= 0 && s <= e && e <= n else { return ""; }
    return buf[s..e];
}

checkfree fn is_already_clean_filename(raw: const u8[:]) -> bool {
    let n = raw.len;
    guard n > 0 && n <= 254 else { return false; }
    guard (PATH_CHAR_LUT[raw[0]] & CH_DOT_OR_SPACE) == 0 else { return false; }
    guard (PATH_CHAR_LUT[raw[n - 1]] & CH_DOT_OR_SPACE) == 0 else { return false; }
    var mask: u8 = 0;
    for b in raw {
        mask |= PATH_CHAR_LUT[b];
    }
    guard (mask & CH_WIN_FORBIDDEN) == 0 else { return false; }
    return !is_windows_reserved(raw);
}

// Sanitizes an untrusted filename for local download storage.
// Fast-paths already-clean filenames with a single branchless LUT pass and zero scratch buffer copy.
// Strips directory prefixes, control/Windows-forbidden chars, leading/trailing dots and spaces,
// preserves file extensions within the 255-byte cap on UTF-8 boundaries, and prefixes Windows
// reserved device stems (`CON`, `PRN`, `LPT1`, etc.) with `_`. Falls back to `"download"`.
//
// Example:
//   "../../CON.txt" -> "_CON.txt"
//   "C:\\evil\\..\\. " -> "download"
fn sanitize_filename<B>(raw: const u8[:], out: B&) -> Error {
    if out.len > 0 { out.clear(); }
    if is_already_clean_filename(raw) {
        guard gp_buf_append(out, raw) else { return Error.BufferTooSmall; }
        return Error.Ok;
    }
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
