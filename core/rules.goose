// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Cross-platform segment rules, Windows DOS device detection, ADS checks, and OutVfs validation.
namespace goose_path;

import std;

import .types;

// Returns true for ASCII C0 controls (0x00..0x1F) and DEL (0x7F).
checkfree inline fn is_control_byte(c: u8) -> bool {
    return c < 0x20 || c == 0x7F;
}

// Returns true if `s` contains any ASCII control byte (< 0x20 or 0x7F).
checkfree fn has_control_byte(s: const u8[:]) -> bool {
    for c in s {
        if is_control_byte(c) { return true; }
    }
    return false;
}

// Returns true for characters disallowed in Windows NTFS/Win32 path components.
checkfree inline fn is_windows_forbidden_char(c: u8) -> bool {
    if is_control_byte(c) { return true; }
    return c == '<' || c == '>' || c == ':' || c == '"'
        || c == '/' || c == '\\' || c == '|' || c == '?' || c == '*';
}

// Returns true when `seg` starts with a Windows drive prefix such as `C:` or `d:`.
checkfree fn has_windows_drive_prefix(seg: const u8[:]) -> bool {
    guard seg.len >= 2 && seg[1] == ':' else { return false; }
    let c0 = seg[0];
    return (c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z');
}

checkfree fn is_reserved_3(c0: u8, c1: u8, c2: u8) -> bool {
    if c0 == 'c' && c1 == 'o' && c2 == 'n' { return true; }
    if c0 == 'p' && c1 == 'r' && c2 == 'n' { return true; }
    if c0 == 'a' && c1 == 'u' && c2 == 'x' { return true; }
    if c0 == 'n' && c1 == 'u' && c2 == 'l' { return true; }
    return false;
}

checkfree fn is_reserved_com_lpt_prefix(c0: u8, c1: u8, c2: u8) -> bool {
    if c0 == 'c' && c1 == 'o' && c2 == 'm' { return true; }
    if c0 == 'l' && c1 == 'p' && c2 == 't' { return true; }
    return false;
}

checkfree fn is_reserved_clock(s: const u8[:]) -> bool {
    guard s.len == 6 else { return false; }
    return ascii_lower(s[0]) == 'c'
        && ascii_lower(s[1]) == 'l'
        && ascii_lower(s[2]) == 'o'
        && ascii_lower(s[3]) == 'c'
        && ascii_lower(s[4]) == 'k'
        && s[5] == '$';
}

checkfree fn extract_device_stem(seg: const u8[:]) -> const u8[:] {
    var end = seg.len;
    while end > 0 && end <= seg.len && (seg[end - 1] == '.' || seg[end - 1] == ' ') {
        end = end - 1;
    }
    guard end > 0 && end <= seg.len else { return ""; }
    var stem_len: i64 = 0;
    while stem_len < end && stem_len < seg.len && seg[stem_len] != '.' {
        stem_len = stem_len + 1;
    }
    while stem_len > 0 && stem_len <= seg.len && seg[stem_len - 1] == ' ' {
        stem_len = stem_len - 1;
    }
    guard stem_len >= 0 && stem_len <= seg.len else { return ""; }
    return seg[..stem_len];
}

checkfree fn is_reserved_superscript_dev(stem: const u8[:]) -> bool {
    guard stem.len == 5 else { return false; }
    guard stem[3] == 0xC2 && (stem[4] == 0xB9 || stem[4] == 0xB2 || stem[4] == 0xB3) else {
        return false;
    }
    return is_reserved_com_lpt_prefix(
        ascii_lower(stem[0]),
        ascii_lower(stem[1]),
        ascii_lower(stem[2]),
    );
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
    let stem = extract_device_stem(seg);
    if stem.len == 3 {
        return is_reserved_3(
            ascii_lower(stem[0]),
            ascii_lower(stem[1]),
            ascii_lower(stem[2]),
        );
    }
    if stem.len == 4 {
        guard stem[3] >= '1' && stem[3] <= '9' else { return false; }
        return is_reserved_com_lpt_prefix(
            ascii_lower(stem[0]),
            ascii_lower(stem[1]),
            ascii_lower(stem[2]),
        );
    }
    if stem.len == 5 {
        return is_reserved_superscript_dev(stem);
    }
    return is_reserved_clock(stem);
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
    for c in name {
        if c == 0 || c == '/' || c == '\\' { return false; }
    }
    return true;
}

// Validates a single path segment for strict cross-platform VFS safety.
// Rejects empty, '.', '..', control bytes (< 0x20 or 0x7F), '/', '\', ':', and Windows devices.
checkfree fn is_valid_segment(seg: const u8[:], max_len: u32) -> bool {
    guard seg.len > 0 && (seg.len as u64) <= max_len else { return false; }
    if seg.len == 1 && seg[0] == '.' { return false; }
    if seg.len == 2 && seg[0] == '.' && seg[1] == '.' { return false; }
    for c in seg {
        if is_control_byte(c) || c == '/' || c == '\\' || c == ':' {
            return false;
        }
    }
    return !is_windows_reserved(seg);
}

// Validates a POSIX relative virtual path (slash-separated segments, no escapes, NULs, or drives).
//
// Example:
//   "app/src/main.js" -> true, "../etc/passwd" -> false, "/abs" -> false
checkfree fn is_safe_posix_rel(path: const u8[:], max_len: u32) -> bool {
    guard path.len > 0 && (path.len as u64) <= max_len else { return false; }
    guard path[0] != '/' && path[0] != '\\' else { return false; }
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

// Validates a slash-separated relative VFS path with no traversal, backslashes, ADS, or devices.
//
// Example:
//   "js/background.js" -> true, "../secret.js" -> false, "/abs.js" -> false, "a/CON.txt" -> false
checkfree fn is_safe_rel(path: const u8[:], max_len: u32) -> bool {
    guard path.len > 0 && (path.len as u64) <= max_len else { return false; }
    guard path[0] != '/' && path[0] != '\\' else { return false; }
    var seg_start: i64 = 0;
    for i in path.len {
        let c = path[i];
        guard !is_control_byte(c) && c != '\\' && c != ':' else { return false; }
        if c == '/' {
            guard seg_start >= 0 && seg_start <= i else { return false; }
            guard is_valid_segment(path[seg_start..i], max_len) else { return false; }
            seg_start = i + 1;
        }
    }
    guard seg_start >= 0 && seg_start <= path.len else { return false; }
    return is_valid_segment(path[seg_start..], max_len);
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
    for c in seg {
        if is_control_byte(c) { return Error.ControlByte; }
        if is_windows_forbidden_char(c) { return Error.ForbiddenChar; }
    }
    let last = seg[seg.len - 1];
    if last == '.' || last == ' ' { return Error.TrailingDotOrSpace; }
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
