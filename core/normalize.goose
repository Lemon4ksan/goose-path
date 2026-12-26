// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Confined VFS normalization, manifest asset splitting, relative import and link resolution, and POSIX slicers.
namespace goose_path;

import std;

import .types;
import .rules;

// Returns the directory portion of a slash-separated virtual path (matching POSIX dirname rules).
//
// Example:
//   "a/b/c.js" -> "a/b", "/a" -> "/", "file.js" -> ".", "" -> "."
checkfree fn dirname(p: const u8[:]) -> const u8[:] {
    guard p.len > 0 else { return "."; }
    var end = p.len;
    while end > 1 && end <= p.len && p[end - 1] == '/' {
        end = end - 1;
    }
    guard end >= 1 && end <= p.len else { return "."; }
    var i = end - 1;
    while i >= 0 && i < p.len {
        if p[i] == '/' {
            if i == 0 { return "/"; }
            return p[..i];
        }
        i = i - 1;
    }
    if p[0] == '/' { return "/"; }
    return ".";
}

// Returns the final segment of a slash-separated virtual path (matching POSIX basename rules).
//
// Example:
//   "a/b/c.js" -> "c.js", "a/b/" -> "b", "/" -> "/", "" -> ""
checkfree fn basename(p: const u8[:]) -> const u8[:] {
    guard p.len > 0 else { return ""; }
    var end = p.len;
    while end > 1 && end <= p.len && p[end - 1] == '/' {
        end = end - 1;
    }
    guard end >= 1 && end <= p.len else { return ""; }
    if end == 1 && p[0] == '/' { return "/"; }
    var i = end - 1;
    while i >= 0 && i < p.len {
        if p[i] == '/' {
            let start = i + 1;
            guard start >= 0 && start <= end else { return ""; }
            return p[start..end];
        }
        i = i - 1;
    }
    return p[..end];
}

// Returns the extension including the leading '.' (or empty if none or leading dotfile).
//
// Example:
//   "dir/file.tar.gz" -> ".gz", ".gitignore" -> "", "README" -> ""
checkfree fn extname(p: const u8[:]) -> const u8[:] {
    let base = basename(p);
    guard base.len > 1 else { return ""; }
    var i = base.len - 1;
    while i > 0 && i < base.len {
        if base[i] == '.' {
            return base[i..];
        }
        i = i - 1;
    }
    return "";
}

// Checks whether `p` ends with exact ASCII byte suffix `suffix`.
checkfree fn ends_with_ascii(p: const u8[:], suffix: const u8[:]) -> bool {
    guard p.len >= suffix.len else { return false; }
    let start = p.len - suffix.len;
    guard start >= 0 && start <= p.len else { return false; }
    return p[start..] == suffix;
}

checkfree fn pop_segment<B>(seg_starts: i64[..128]&, out: B&) -> bool {
    guard seg_starts.len > 0 else { return false; }
    let top = seg_starts.len - 1;
    guard top >= 0 && top < seg_starts.len else { return false; }
    let prev = seg_starts[top];
    seg_starts.pop();
    gp_buf_truncate(out, prev);
    return true;
}

checkfree fn push_segment<B>(
    seg:        const u8[:],
    max_len:    u32,
    need_slash: bool,
    seg_starts: i64[..128]&,
    out:        B&,
) -> Error {
    guard seg_starts.len < MAX_DEPTH else { return Error.NestingTooDeep; }
    let add_len = (seg.len as u64) + (if need_slash { 1 } else { 0 });
    guard (out.len as u64) + add_len <= max_len else { return Error.PathTooLong; }
    let mark = out.len;
    if need_slash {
        guard gp_buf_push(out, '/') else { return Error.BufferTooSmall; }
    }
    guard gp_buf_append(out, seg) else { return Error.BufferTooSmall; }
    seg_starts.push(mark);
    return Error.Ok;
}

checkfree fn scan_confined_segment(src: const u8[:], idx: i64&) -> const u8[:], Error {
    var i = idx;
    while i >= 0 && i < src.len && src[i] == '/' {
        i = i + 1;
    }
    if i < 0 || i >= src.len {
        idx = src.len;
        return "", Error.Ok;
    }
    let start = i;
    while i < src.len && src[i] != '/' {
        let c = src[i];
        if is_control_byte(c) { return "", Error.ControlByte; }
        if c == '\\' || c == ':' { return "", Error.ForbiddenChar; }
        i = i + 1;
    }
    idx = i;
    guard start <= i && i <= src.len else { return "", Error.InvalidPath; }
    return src[start..i], Error.Ok;
}

checkfree fn apply_confined_segment<B>(
    seg:        const u8[:],
    max_len:    u32,
    seg_starts: i64[..128]&,
    out:        B&,
) -> Error {
    if seg.len == 1 && seg[0] == '.' { return Error.Ok; }
    if seg.len == 2 && seg[0] == '.' && seg[1] == '.' {
        guard pop_segment(seg_starts, out) else { return Error.TraversalEscape; }
        return Error.Ok;
    }
    guard !is_windows_reserved(seg) else { return Error.ReservedName; }
    return push_segment(seg, max_len, out.len > 0, seg_starts, out);
}

// Normalizes slash-separated segments in `src` strictly inside a virtual root.
// Rejects '..' escapes above root, backslashes, colons/ADS, control bytes, and Windows devices.
// Clears `out` on error.
//
// Example:
//   "/a/./b/../c.js" -> "a/c.js"
//   "a/../../secret" -> Error.TraversalEscape
// Invariant(confined-rollback): Uses defer rollback so any traversal escape, forbidden byte, or capacity failure leaves out empty.
// Cost: callers reading partial output after ignoring an error could open an unverified prefix path.
fn normalize_confined<B>(
    src:     const u8[:],
    max_len: u32,
    out:     B&,
) -> Error {
    if out.len > 0 { out.clear(); }
    var committed = false;
    defer if !committed { out.clear(); };

    var seg_starts: i64[..128] = [];
    var i:          i64        = 0;
    while i < src.len {
        let seg, serr = scan_confined_segment(src, i);
        guard serr == Error.Ok else { return serr; }
        if seg.len == 0 { break; }
        let aerr = apply_confined_segment(seg, max_len, seg_starts, out);
        guard aerr == Error.Ok else { return aerr; }
    }
    guard out.len > 0 else { return Error.InvalidPath; }
    committed = true;
    return Error.Ok;
}

checkfree fn emit_parent_segment<B>(max_len: u32, out: B&) -> Error {
    let need_slash = out.len > 0;
    let add_len: u64 = if need_slash { 3 } else { 2 };
    guard (out.len as u64) + add_len <= max_len else { return Error.PathTooLong; }
    if need_slash {
        guard gp_buf_push(out, '/') else { return Error.BufferTooSmall; }
    }
    guard gp_buf_append(out, "..") else { return Error.BufferTooSmall; }
    return Error.Ok;
}

checkfree fn scan_posix_segment(input: const u8[:], idx: i64&) -> const u8[:], Error {
    var i = idx;
    while i >= 0 && i < input.len && (input[i] == '/' || input[i] == '\\') {
        i = i + 1;
    }
    if i < 0 || i >= input.len {
        idx = input.len;
        return "", Error.Ok;
    }
    let start = i;
    while i < input.len && input[i] != '/' && input[i] != '\\' {
        guard input[i] != 0 else { return "", Error.ControlByte; }
        i = i + 1;
    }
    idx = i;
    guard start <= i && i <= input.len else { return "", Error.InvalidPath; }
    return input[start..i], Error.Ok;
}

checkfree fn apply_posix_segment<B>(
    seg:        const u8[:],
    mode:       ConfineMode,
    is_abs:     bool,
    max_len:    u32,
    seg_starts: i64[..128]&,
    out:        B&,
) -> Error {
    if seg.len == 1 && seg[0] == '.' { return Error.Ok; }
    if seg.len == 2 && seg[0] == '.' && seg[1] == '.' {
        if pop_segment(seg_starts, out) { return Error.Ok; }
        guard mode == ConfineMode.AllowParent && !is_abs else {
            return Error.TraversalEscape;
        }
        return emit_parent_segment(max_len, out);
    }
    guard !has_windows_drive_prefix(seg) else { return Error.ForbiddenChar; }
    let need_slash = out.len > 0 && !(is_abs && out.len == 1);
    return push_segment(seg, max_len, need_slash, seg_starts, out);
}

fn normalize_posix_loop<B>(
    input:   const u8[:],
    mode:    ConfineMode,
    is_abs:  bool,
    max_len: u32,
    out:     B&,
) -> Error {
    var seg_starts: i64[..128] = [];
    var i:          i64        = 0;
    while i < input.len {
        let seg, serr = scan_posix_segment(input, i);
        guard serr == Error.Ok else { return serr; }
        if seg.len == 0 { break; }
        let aerr = apply_posix_segment(seg, mode, is_abs, max_len, seg_starts, out);
        guard aerr == Error.Ok else { return aerr; }
    }
    return Error.Ok;
}

// Normalizes a POSIX-style path into `out`, collapsing redundant separators and `.`/`..` segments.
// In `ConfineMode.Strict`, escaping above root returns `Error.TraversalEscape`.
// In `ConfineMode.AllowParent`, relative paths preserve leading `..` segments within `max_len`.
//
// Example:
//   "/a/b/../c/./d.js" (Strict) -> "/a/c/d.js"
//   "../a/../.." (AllowParent)  -> "../.."
//   "a/../../b" (Strict)        -> Error.TraversalEscape
// Invariant(parent-dotdot-order): Emits non-collapsible leading ".." segments directly without pushing them onto seg_starts so subsequent ".." segments never pop them or drop trailing escapes.
// Cost: paths like "../a/../.." would silently lose the second parent step or pop a literal "..".
fn normalize<B>(
    input:   const u8[:],
    mode:    ConfineMode,
    max_len: u32,
    out:     B&,
) -> Error {
    if out.len > 0 { out.clear(); }
    var committed = false;
    defer if !committed { out.clear(); };

    guard input.len > 0 else {
        guard max_len >= 1 else { return Error.PathTooLong; }
        guard gp_buf_push(out, '.') else { return Error.BufferTooSmall; }
        committed = true;
        return Error.Ok;
    }
    guard (input.len as u64) <= max_len else { return Error.PathTooLong; }

    let is_abs = input[0] == '/';
    if is_abs {
        guard gp_buf_push(out, '/') else { return Error.BufferTooSmall; }
    }
    let err = normalize_posix_loop(input, mode, is_abs, max_len, out);
    guard err == Error.Ok else { return err; }

    if out.len == 0 {
        guard gp_buf_push(out, '.') else { return Error.BufferTooSmall; }
    }
    committed = true;
    return Error.Ok;
}

checkfree fn find_byte_before(s: const u8[:], limit: i64, needle: u8) -> i64 {
    let lim = if limit < s.len { limit } else { s.len };
    guard lim >= 0 else { return 0; }
    for i in lim {
        if s[i] == needle { return i; }
    }
    return lim;
}

checkfree fn extract_suffix_span(
    raw:   const u8[:],
    delim: i64,
    end:   i64,
) -> StrSpan, Error {
    if delim >= end { return StrSpan { .. }, Error.Ok; }
    let off = delim + 1;
    let len = end - off;
    guard off >= 0 && off <= end && end <= raw.len else {
        return StrSpan { .. }, Error.InvalidPath;
    }
    guard !has_control_byte(raw[off..end]) else {
        return StrSpan { .. }, Error.ControlByte;
    }
    return StrSpan { off: off as! u32, len: len as! u32 }, Error.Ok;
}

// Normalizes a manifest asset path: strips leading '/' and './', splits '?query' and '#fragment',
// resolves internal '..' strictly within VFS root, and writes the relative path into `out_path`.
//
// Example:
//   "/options/index.html#settings" -> out_path = "options/index.html", frag = "settings"
//   "./a/../b.html?x=1#top" -> out_path = "b.html", query = "x=1", frag = "top"
fn normalize_asset<B>(
    raw:      const u8[:],
    max_len:  u32,
    out_path: B&,
) -> AssetParts, Error {
    var parts = AssetParts { .. };
    if out_path.len > 0 { out_path.clear(); }
    guard raw.len > 0 else { return parts, Error.InvalidPath; }
    guard (raw.len as u64) <= 0xFFFFFFFF else { return parts, Error.PathTooLong; }

    let frag_pos = find_byte_before(raw, raw.len, '#');
    let f_span, ferr = extract_suffix_span(raw, frag_pos, raw.len);
    guard ferr == Error.Ok else { return AssetParts { .. }, ferr; }
    parts.frag = f_span;

    let query_pos = find_byte_before(raw, frag_pos, '?');
    let q_span, qerr = extract_suffix_span(raw, query_pos, frag_pos);
    guard qerr == Error.Ok else { return AssetParts { .. }, qerr; }
    parts.query = q_span;

    guard query_pos > 0 && query_pos <= raw.len else {
        return AssetParts { .. }, Error.InvalidPath;
    }
    let err = normalize_confined(raw[..query_pos], max_len, out_path);
    guard err == Error.Ok else { return AssetParts { .. }, err; }
    return parts, Error.Ok;
}

// Resolves a relative import path against `base_file` inside VFS root.
// Leading '/' resolves from VFS root; escaping above root returns `Error.TraversalEscape`.
//
// Example:
//   base_file = "background/init.js", rel = "../common/utils.js" -> "common/utils.js"
//   base_file = "background/init.js", rel = "../../etc/passwd" -> TraversalEscape
fn normalize_import<B>(
    base_file: const u8[:],
    rel:       const u8[:],
    max_len:   u32,
    out:       B&,
) -> Error {
    if out.len > 0 { out.clear(); }
    guard rel.len > 0 else { return Error.InvalidPath; }
    if rel[0] == '/' {
        return normalize_confined(rel, max_len, out);
    }

    var dir_end: i64 = 0;
    for i in base_file.len {
        if base_file[i] == '/' {
            dir_end = i;
        }
    }
    let dir_len = dir_end as u64;
    let need = (if dir_len > 0 { dir_len + 1 } else { 0 }) + (rel.len as u64);
    guard need <= MAX_COMBINED_BYTES else { return Error.PathTooLong; }

    var combined: u8[..4096] = [];
    if dir_end > 0 && dir_end <= base_file.len {
        combined.append(base_file[..dir_end]);
        combined.push('/');
    }
    combined.append(rel);
    return normalize_confined(combined[..], max_len, out);
}

// Resolves a relative symlink target relative to `base_dir` and rejects escapes above root.
// Rejects absolute targets, backslashes, control bytes, ADS colons, and Windows reserved devices.
//
// Example:
//   base_dir = "lib/sub", target = "../util.js" -> "lib/util.js"
//   base_dir = "lib", target = "../../etc/passwd" -> TraversalEscape
// Defense(symlink-confinement): Rejects absolute targets and base_dir roots before combining and strictly normalizes inside the virtual root.
// Cost: archive symlink targets pointing to "/etc/passwd" or "../../secret" would escape the extraction root.
fn resolve_confined_link<B>(
    base_dir: const u8[:],
    target:   const u8[:],
    max_len:  u32,
    out:      B&,
) -> Error {
    if out.len > 0 { out.clear(); }
    guard target.len > 0 else { return Error.InvalidPath; }
    guard target[0] != '/' && target[0] != '\\' else { return Error.InvalidPath; }
    if base_dir.len > 0 && (base_dir[0] == '/' || base_dir[0] == '\\') {
        return Error.InvalidPath;
    }

    let needed = (if base_dir.len > 0 { (base_dir.len as u64) + 1 } else { 0 })
        + (target.len as u64);
    guard needed <= MAX_COMBINED_BYTES else { return Error.PathTooLong; }

    var combined: u8[..4096] = [];
    if base_dir.len > 0 {
        combined.append(base_dir);
        combined.push('/');
    }
    combined.append(target);
    let err = normalize_confined(combined[..], max_len, out);
    guard err == Error.Ok else { return err; }
    guard is_safe_rel(out[..], max_len) else {
        out.clear();
        return Error.InvalidPath;
    }
    return Error.Ok;
}
