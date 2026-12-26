// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Cross-platform segment rules, 256-entry path-char LUT, Windows DOS device detection, ADS checks, and OutVfs validation.
namespace goose_path;

import std;

import .types;

const CH_CTL:           u8 = 0x01;
const CH_WIN_FORBIDDEN: u8 = 0x02;
const CH_VFS_BAD:       u8 = 0x04;
const CH_ALPHA:         u8 = 0x08;
const CH_RESERVED_LEAD: u8 = 0x10;
const CH_DOT_OR_SPACE:  u8 = 0x20;
const CH_SEP:           u8 = 0x40;
const CH_POSIX_BAD:     u8 = 0x80;

// 256-entry bitmask classifying path safety classes in a single L1 table load.
const PATH_CHAR_LUT: const u8[256] = [
    0x87, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
    0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
    0x20, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x20, 0xC6,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x02, 0x02,
    0x00, 0x18, 0x08, 0x18, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x18, 0x08, 0x18, 0x08,
    0x18, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x00, 0xC6, 0x00, 0x00, 0x00,
    0x00, 0x18, 0x08, 0x18, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x18, 0x08, 0x18, 0x08,
    0x18, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x00, 0x02, 0x00, 0x00, 0x07,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

// Returns true for ASCII C0 controls (0x00..0x1F) and DEL (0x7F).
checkfree inline fn is_control_byte(c: u8) -> bool {
    return (PATH_CHAR_LUT[c] & CH_CTL) != 0;
}

// Returns true if `s` contains any ASCII control byte (< 0x20 or 0x7F) using 64-bit SWAR fast-skip.
checkfree fn has_control_byte(s: const u8[:]) -> bool {
    let n = s.len;
    var i: i64 = 0;
    while i + 8 <= n && gp_swar_is_clean_ascii(gp_read_le_u64(s, i)) {
        i += 8;
    }
    while i >= 0 && i < n {
        if (PATH_CHAR_LUT[s[i]] & CH_CTL) != 0 { return true; }
        i += 1;
    }
    return false;
}

// Returns true for characters disallowed in Windows NTFS/Win32 path components.
checkfree inline fn is_windows_forbidden_char(c: u8) -> bool {
    return (PATH_CHAR_LUT[c] & CH_WIN_FORBIDDEN) != 0;
}

// Returns true when `seg` starts with a Windows drive prefix such as `C:` or `d:`.
checkfree inline fn has_windows_drive_prefix(seg: const u8[:]) -> bool {
    guard seg.len >= 2 && seg[1] == ':' else { return false; }
    return (PATH_CHAR_LUT[seg[0]] & CH_ALPHA) != 0;
}

// Returns true when `seg[k..]` consists only of optional spaces followed by end-of-string or '.'.
checkfree inline fn is_stem_end_after(seg: const u8[:], k: i64) -> bool {
    let n = seg.len;
    var i = k;
    while i >= 0 && i < n && seg[i] == ' ' {
        i += 1;
    }
    return i >= n || seg[i] == '.';
}

checkfree fn is_reserved_com_lpt_tail(seg: const u8[:]) -> bool {
    let n = seg.len;
    guard n >= 4 else { return false; }
    let c3 = seg[3];
    if c3 >= '1' && c3 <= '9' {
        return is_stem_end_after(seg, 4);
    }
    if n >= 5 && c3 == 0xC2 {
        let c4 = seg[4];
        if c4 == 0xB9 || c4 == 0xB2 || c4 == 0xB3 {
            return is_stem_end_after(seg, 5);
        }
    }
    return false;
}

checkfree fn is_reserved_clock_tail(seg: const u8[:]) -> bool {
    guard seg.len >= 6 else { return false; }
    guard (seg[3] | 0x20) == 'c' && (seg[4] | 0x20) == 'k' && seg[5] == '$' else {
        return false;
    }
    return is_stem_end_after(seg, 6);
}

// Returns true when `seg` matches a Windows DOS reserved device name (case-insensitive),
// ignoring any extension after the first '.' and trailing dots or spaces on the stem.
// Covers CON, PRN, AUX, NUL, CLOCK$, COM1..COM9, LPT1..LPT9, and UTF-8 superscript 1..3 variants.
//
// Example:
//   "CON" -> true, "con.txt" -> true, "CON .txt" -> true, "Nul " -> true, "COM0" -> false
// Defense(windows-dos-devices): Strips trailing dots and spaces from both the segment and stem before checking DOS device names including superscript COM/LPT variants.
// Cost: writing to files like "CON .txt" or "COM¹.log" on Windows redirects I/O to device handles or fails open.
checkfree fn is_windows_reserved(seg: const u8[:]) -> bool {
    guard seg.len >= 3 && (PATH_CHAR_LUT[seg[0]] & CH_RESERVED_LEAD) != 0 else {
        return false;
    }
    let p3 = ((seg[0] as u32) | 0x20)
        | (((seg[1] as u32) | 0x20) << 8)
        | (((seg[2] as u32) | 0x20) << 16);
    if p3 == 0x006E6F63 || p3 == 0x006E7270 || p3 == 0x00787561 || p3 == 0x006C756E {
        return is_stem_end_after(seg, 3);
    }
    if p3 == 0x006D6F63 || p3 == 0x0074706C {
        return is_reserved_com_lpt_tail(seg);
    }
    if p3 == 0x006F6C63 {
        return is_reserved_clock_tail(seg);
    }
    return false;
}

// Validates a single POSIX archive entry name segment.
// Rejects empty names, '.', '..', slashes, backslashes, NUL bytes, and Windows drive prefixes.
//
// Example:
//   "main.js" -> true, ".." -> false, "a/b" -> false, "C:" -> false
checkfree fn is_valid_entry_name(name: const u8[:], max_len: u32) -> bool {
    guard name.len > 0 && (name.len as u64) <= max_len else { return false; }
    if name.len == 1 && name[0] == '.' { return false; }
    if name.len == 2 && name[0] == '.' && name[1] == '.' { return false; }
    if has_windows_drive_prefix(name) { return false; }
    var mask: u8 = 0;
    for c in name {
        mask |= PATH_CHAR_LUT[c];
    }
    return (mask & CH_POSIX_BAD) == 0;
}

checkfree inline fn is_dot_or_reserved(seg: const u8[:]) -> bool {
    if seg.len == 1 && seg[0] == '.' { return true; }
    if seg.len == 2 && seg[0] == '.' && seg[1] == '.' { return true; }
    return is_windows_reserved(seg);
}

// Validates a single path segment for strict cross-platform VFS safety.
// Rejects empty, '.', '..', control bytes (< 0x20 or 0x7F), '/', '\', ':', and Windows devices.
checkfree fn is_valid_segment(seg: const u8[:], max_len: u32) -> bool {
    let n = seg.len;
    guard n > 0 && (n as u64) <= max_len else { return false; }
    guard !is_dot_or_reserved(seg) else { return false; }
    var i: i64 = 0;
    while i + 8 <= n && gp_swar_is_clean_vfs_seg(gp_read_le_u64(seg, i)) {
        i += 8;
    }
    var mask: u8 = 0;
    while i >= 0 && i < n {
        mask |= PATH_CHAR_LUT[seg[i]];
        i += 1;
    }
    return (mask & CH_VFS_BAD) == 0;
}

// Validates a POSIX relative virtual path (slash-separated segments, no escapes, NULs, or drives).
//
// Example:
//   "app/src/main.js" -> true, "../etc/passwd" -> false, "/abs" -> false
checkfree fn is_safe_posix_rel(path: const u8[:], max_len: u32) -> bool {
    guard path.len > 0 && (path.len as u64) <= max_len else { return false; }
    guard (PATH_CHAR_LUT[path[0]] & CH_SEP) == 0 else { return false; }
    var seg_start: i64 = 0;
    for i in path.len {
        let c = path[i];
        guard c != 0 && c != '\\' else { return false; }
        if c == '/' {
            guard seg_start >= 0 && seg_start <= i else { return false; }
            guard is_valid_entry_name(path[seg_start..i], max_len) else { return false; }
            seg_start = i + 1;
        }
    }
    guard seg_start >= 0 && seg_start <= path.len else { return false; }
    return is_valid_entry_name(path[seg_start..], max_len);
}

checkfree fn scan_safe_seg_end(path: const u8[:], start: i64, n: i64) -> i64 {
    var i = start;
    while i + 8 <= n && gp_swar_is_clean_vfs_seg(gp_read_le_u64(path, i)) {
        i += 8;
    }
    while i >= 0 && i < n && (PATH_CHAR_LUT[path[i]] & CH_VFS_BAD) == 0 {
        i += 1;
    }
    if i >= 0 && i < n && path[i] != '/' { return -1; }
    return i;
}

// Single-pass SWAR + LUT validator for slash-separated relative VFS paths.
//
// Example:
//   "js/background.js" -> true, "../secret.js" -> false, "/abs.js" -> false, "a/CON.txt" -> false
checkfree fn is_safe_rel(path: const u8[:], max_len: u32) -> bool {
    let n = path.len;
    guard n > 0 && (n as u64) <= max_len else { return false; }
    guard (PATH_CHAR_LUT[path[0]] & CH_SEP) == 0 && path[n - 1] != '/' else { return false; }

    var seg_start: i64 = 0;
    while seg_start < n {
        let end = scan_safe_seg_end(path, seg_start, n);
        guard end > seg_start && end <= n else { return false; }
        guard !is_dot_or_reserved(path[seg_start..end]) else { return false; }
        seg_start = end + 1;
    }
    return true;
}

// Validates a single segment for host filesystem output VFS writes.
// Rejects '.', '..', control bytes, Windows forbidden chars (including ':' ADS), reserved devices,
// and trailing dots or spaces.
// Defense(ntfs-ads-and-trailing): Rejects colons, NTFS forbidden chars, and trailing dots or spaces on every output segment.
// Cost: Windows silently strips trailing dots or opens NTFS Alternate Data Streams such as file.txt:Zone.Identifier.
checkfree fn validate_out_vfs_segment(seg: const u8[:], max_len: u32) -> Error {
    guard seg.len > 0 else { return Error.InvalidPath; }
    guard (seg.len as u64) <= max_len else { return Error.PathTooLong; }
    if seg.len == 1 && seg[0] == '.' { return Error.InvalidPath; }
    if seg.len == 2 && seg[0] == '.' && seg[1] == '.' { return Error.TraversalEscape; }
    var mask: u8 = 0;
    for c in seg {
        mask |= PATH_CHAR_LUT[c];
    }
    if (mask & CH_CTL) != 0 { return Error.ControlByte; }
    if (mask & CH_WIN_FORBIDDEN) != 0 { return Error.ForbiddenChar; }
    if (PATH_CHAR_LUT[seg[seg.len - 1]] & CH_DOT_OR_SPACE) != 0 {
        return Error.TrailingDotOrSpace;
    }
    if is_windows_reserved(seg) { return Error.ReservedName; }
    return Error.Ok;
}

checkfree fn validate_out_vfs_slice(path: const u8[:], start: i64, end: i64, max_len: u32) -> Error {
    guard start >= 0 && start < end && end <= path.len else { return Error.InvalidPath; }
    return validate_out_vfs_segment(path[start..end], max_len);
}

// Validates a relative path targeting a confined output directory (`OutVfs`).
// Rejects traversal, empty segments, leading/trailing '/', backslashes, colons/ADS, control bytes,
// NTFS forbidden chars, trailing dots/spaces, and Windows reserved device names.
//
// Example:
//   "reports/items.jsonl" -> Ok
//   "dir/file:ads" -> ForbiddenChar, "dir/CON.txt" -> ReservedName, "dir/name." -> TrailingDotOrSpace
checkfree fn validate_out_vfs(path: const u8[:], max_len: u32) -> Error {
    guard path.len > 0 else { return Error.InvalidPath; }
    guard (path.len as u64) <= max_len else { return Error.PathTooLong; }
    guard path[0] != '/' && path[path.len - 1] != '/' else { return Error.InvalidPath; }

    var seg_start: i64 = 0;
    for i in path.len {
        if path[i] == '/' {
            let err = validate_out_vfs_slice(path, seg_start, i, max_len);
            guard err == Error.Ok else { return err; }
            seg_start = i + 1;
        }
    }
    return validate_out_vfs_slice(path, seg_start, path.len, max_len);
}
