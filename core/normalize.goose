// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Confined VFS normalization, manifest asset splitting, relative import and link resolution, and POSIX slicers.
namespace goose_path;

import std;

import .types;
import .rules;

checkfree inline fn trim_trailing_slashes(p: const u8[:]) -> i64 {
    let n = p.len;
    var end = n;
    while end > 1 && p[end - 1] == '/' {
        end -= 1;
    }
    return end;
}

// Returns the directory portion of a slash-separated virtual path (matching POSIX dirname rules).
//
// Example:
//   "a/b/c.js" -> "a/b", "/a" -> "/", "file.js" -> ".", "" -> "."
checkfree fn dirname(p: const u8[:]) -> const u8[:] {
    guard p.len > 0 else { return "."; }
    let end = trim_trailing_slashes(p);
    let slash = gp_rfind_byte_swar(p, end, '/');
    if slash == 0 { return "/"; }
    if slash > 0 && slash <= p.len { return p[..slash]; }
    return ".";
}

// Returns the final segment of a slash-separated virtual path (matching POSIX basename rules).
//
// Example:
//   "a/b/c.js" -> "c.js", "a/b/" -> "b", "/" -> "/", "" -> ""
checkfree fn basename(p: const u8[:]) -> const u8[:] {
    guard p.len > 0 else { return ""; }
    let end = trim_trailing_slashes(p);
    guard end >= 1 && end <= p.len else { return ""; }
    if end == 1 && p[0] == '/' { return "/"; }
    let slash = gp_rfind_byte_swar(p, end, '/');
    if slash >= 0 {
        let start = slash + 1;
        guard start >= 0 && start <= end else { return ""; }
        return p[start..end];
    }
    return p[..end];
}

// Returns the extension including the leading '.' (or empty if none or leading dotfile).
//
// Example:
//   "dir/file.tar.gz" -> ".gz", ".gitignore" -> "", "README" -> ""
checkfree fn extname(p: const u8[:]) -> const u8[:] {
    let base = basename(p);
    let n = base.len;
    guard n > 1 else { return ""; }
    let dot = gp_rfind_byte_swar(base, n, '.');
    if dot > 0 && dot < n {
        return base[dot..];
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

// Pops the last appended segment from `out` in place using only a depth counter (zero stack array).
checkfree fn pop_segment<B>(depth: i64&, is_abs: bool, out: B&) -> bool {
    guard depth > 0 else { return false; }
    depth -= 1;
    var k = out.len;
    while k > 0 && k <= out.len && out[k - 1] != '/' {
        k -= 1;
    }
    var target: i64 = 0;
    if k == 1 && is_abs {
        target = 1;
    } else if k > 0 {
        target = k - 1;
    }
    gp_buf_truncate(out, target);
    return true;
}

checkfree fn push_segment<B>(
    seg:        const u8[:],
    max_len:    u32,
    need_slash: bool,
    depth:      i64&,
    out:        B&,
) -> Error {
    guard depth < MAX_DEPTH else { return Error.NestingTooDeep; }
    let add_len = (seg.len as u64) + (if need_slash { 1 } else { 0 });
    guard (out.len as u64) + add_len <= max_len else { return Error.PathTooLong; }
    if need_slash {
        guard gp_buf_push(out, '/') else { return Error.BufferTooSmall; }
    }
    guard gp_buf_append(out, seg) else { return Error.BufferTooSmall; }
    depth += 1;
    return Error.Ok;
}

checkfree fn scan_confined_segment(src: const u8[:], idx: i64&) -> const u8[:], Error {
    let n = src.len;
    var i = idx;
    while i >= 0 && i < n && src[i] == '/' {
        i += 1;
    }
    if i < 0 || i >= n {
        idx = n;
        return "", Error.Ok;
    }
    let start = i;
    while i >= 0 && i < n && (PATH_CHAR_LUT[src[i]] & CH_VFS_BAD) == 0 {
        i += 1;
    }
    if i >= 0 && i < n && src[i] != '/' {
        let err = if (PATH_CHAR_LUT[src[i]] & CH_CTL) != 0 {
            Error.ControlByte
        } else {
            Error.ForbiddenChar
        };
        return "", err;
    }
    idx = i;
    guard start <= i && i <= n else { return "", Error.InvalidPath; }
    return src[start..i], Error.Ok;
}

checkfree fn apply_confined_segment<B>(
    seg:     const u8[:],
    max_len: u32,
    depth:   i64&,
    out:     B&,
) -> Error {
    if seg.len == 1 && seg[0] == '.' { return Error.Ok; }
    if seg.len == 2 && seg[0] == '.' && seg[1] == '.' {
        guard pop_segment(depth, false, out) else { return Error.TraversalEscape; }
        return Error.Ok;
    }
    guard !is_windows_reserved(seg) else { return Error.ReservedName; }
    return push_segment(seg, max_len, out.len > 0, depth, out);
}

fn normalize_confined_from<B>(
    src:       const u8[:],
    start_idx: i64,
    init_dep:  i64,
    max_len:   u32,
    out:       B&,
) -> Error {
    var depth = init_dep;
    let n = src.len;
    var i = start_idx;
    while i < n {
        let seg, serr = scan_confined_segment(src, i);
        guard serr == Error.Ok else { return serr; }
        if seg.len == 0 { break; }
        let aerr = apply_confined_segment(seg, max_len, depth, out);
        guard aerr == Error.Ok else { return aerr; }
    }
    guard out.len > 0 else { return Error.InvalidPath; }
    return Error.Ok;
}

// Scans the maximal clean canonical prefix of `src`, returning `(resume_idx, depth)` with zero stack arrays.
// Returns `(src.len, depth)` when the entire path is already canonical.
checkfree fn scan_canonical_prefix(src: const u8[:]) -> i64, i64 {
    let n = src.len;
    var seg_start: i64 = 0;
    var depth:     i64 = 0;
    while seg_start < n {
        let end = scan_safe_seg_end(src, seg_start, n);
        if end <= seg_start || end > n || depth >= MAX_DEPTH {
            return seg_start, depth;
        }
        if is_dot_or_reserved(src[seg_start..end]) {
            return seg_start, depth;
        }
        depth += 1;
        seg_start = end + 1;
    }
    return n, depth;
}

// Normalizes slash-separated segments in `src` strictly inside a virtual root.
// Single-pass delayed materialization with zero stack array overhead: canonical paths perform one
// SWAR+LUT scan and one buffer append; dirty paths bulk-copy their clean prefix once and resume.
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
    let n = src.len;
    guard n > 0 else { return Error.InvalidPath; }

    var resume_idx: i64 = 0;
    var init_depth: i64 = 0;
    if (n as u64) <= max_len
        && (PATH_CHAR_LUT[src[0]] & CH_SEP) == 0
        && src[0] != '.'
        && src[n - 1] != '/' {
        let r_idx, dep = scan_canonical_prefix(src);
        if r_idx >= n {
            guard gp_buf_append(out, src) else { return Error.BufferTooSmall; }
            return Error.Ok;
        }
        resume_idx = r_idx;
        init_depth = dep;
    }

    var committed = false;
    defer if !committed { out.clear(); };

    if resume_idx > 1 && resume_idx <= n {
        guard gp_buf_append(out, src[..resume_idx - 1]) else {
            return Error.BufferTooSmall;
        }
    }
    let err = normalize_confined_from(src, resume_idx, init_depth, max_len, out);
    guard err == Error.Ok else { return err; }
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
    let n = input.len;
    var i = idx;
    while i >= 0 && i < n && (PATH_CHAR_LUT[input[i]] & CH_SEP) != 0 {
        i += 1;
    }
    if i < 0 || i >= n {
        idx = n;
        return "", Error.Ok;
    }
    let start = i;
    while i < n && (PATH_CHAR_LUT[input[i]] & CH_SEP) == 0 {
        guard input[i] != 0 else { return "", Error.ControlByte; }
        i += 1;
    }
    idx = i;
    guard start <= i && i <= n else { return "", Error.InvalidPath; }
    return input[start..i], Error.Ok;
}

checkfree fn apply_posix_segment<B>(
    seg:     const u8[:],
    mode:    ConfineMode,
    is_abs:  bool,
    max_len: u32,
    depth:   i64&,
    out:     B&,
) -> Error {
    if seg.len == 1 && seg[0] == '.' { return Error.Ok; }
    if seg.len == 2 && seg[0] == '.' && seg[1] == '.' {
        if pop_segment(depth, is_abs, out) { return Error.Ok; }
        guard mode == ConfineMode.AllowParent && !is_abs else {
            return Error.TraversalEscape;
        }
        return emit_parent_segment(max_len, out);
    }
    guard !has_windows_drive_prefix(seg) else { return Error.ForbiddenChar; }
    let need_slash = out.len > 0 && !(is_abs && out.len == 1);
    return push_segment(seg, max_len, need_slash, depth, out);
}

fn normalize_posix_loop<B>(
    input:   const u8[:],
    mode:    ConfineMode,
    is_abs:  bool,
    max_len: u32,
    out:     B&,
) -> Error {
    var depth: i64 = 0;
    let n = input.len;
    var i: i64 = 0;
    while i < n {
        let seg, serr = scan_posix_segment(input, i);
        guard serr == Error.Ok else { return serr; }
        if seg.len == 0 { break; }
        let aerr = apply_posix_segment(seg, mode, is_abs, max_len, depth, out);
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

checkfree fn split_asset_parts(raw: const u8[:], first_delim: i64) -> AssetParts, i64, Error {
    var parts = AssetParts { .. };
    let n = raw.len;
    guard first_delim >= 0 && first_delim < n else {
        return parts, n, Error.Ok;
    }
    if raw[first_delim] == '#' {
        let f_span, ferr = extract_suffix_span(raw, first_delim, n);
        guard ferr == Error.Ok else { return AssetParts { .. }, 0, ferr; }
        parts.frag = f_span;
        return parts, first_delim, Error.Ok;
    }
    let found_hash = gp_find_byte_swar(raw, first_delim + 1, n, '#');
    let frag_pos = if found_hash >= 0 { found_hash } else { n };
    let f_span, ferr = extract_suffix_span(raw, frag_pos, n);
    guard ferr == Error.Ok else { return AssetParts { .. }, 0, ferr; }
    parts.frag = f_span;

    let q_span, qerr = extract_suffix_span(raw, first_delim, frag_pos);
    guard qerr == Error.Ok else { return AssetParts { .. }, 0, qerr; }
    parts.query = q_span;
    return parts, first_delim, Error.Ok;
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
    if out_path.len > 0 { out_path.clear(); }
    guard raw.len > 0 else { return AssetParts { .. }, Error.InvalidPath; }
    guard (raw.len as u64) <= 0xFFFFFFFF else { return AssetParts { .. }, Error.PathTooLong; }

    let delim = gp_find_pair_swar(raw, '?', '#');
    if delim < 0 {
        let err = normalize_confined(raw, max_len, out_path);
        return AssetParts { .. }, err;
    }
    let parts, path_end, serr = split_asset_parts(raw, delim);
    guard serr == Error.Ok else { return AssetParts { .. }, serr; }
    guard path_end > 0 && path_end <= raw.len else {
        return AssetParts { .. }, Error.InvalidPath;
    }
    let err = normalize_confined(raw[..path_end], max_len, out_path);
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

    let slash = gp_rfind_byte_swar(base_file, base_file.len, '/');
    let dir_end = if slash > 0 { slash } else { 0 };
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
    guard (PATH_CHAR_LUT[target[0]] & CH_SEP) == 0 else { return Error.InvalidPath; }
    if base_dir.len > 0 && (PATH_CHAR_LUT[base_dir[0]] & CH_SEP) != 0 {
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
