// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Core error types, confinement modes, zero-copy spans, SWAR helpers, and bounded buffer utilities for goose-path.
namespace goose_path;

import std;

// Default maximum virtual path length enforced when callers do not pick a smaller ceiling.
const DEFAULT_MAX_BYTES: u32 = 1024;

// Maximum sanitized download filename length in bytes (ext4/APFS/NTFS 255-byte component ceiling).
const MAX_FILENAME_BYTES: i64 = 255;

// Maximum segment nesting depth tracked iteratively on the stack during normalization.
const MAX_DEPTH: i64 = 128;

// Maximum combined scratch buffer size for relative import and confined link resolution.
const MAX_COMBINED_BYTES: u64 = 4096;

// Error codes returned by path validation, normalization, link resolution, and filename sanitization.
enum Error {
    Ok,
    InvalidPath,
    TraversalEscape,
    PathTooLong,
    NestingTooDeep,
    ReservedName,
    ForbiddenChar,
    ControlByte,
    TrailingDotOrSpace,
    BufferTooSmall,
}

// Returns the stable ASCII name for an `Error` variant.
checkfree fn error_name(err: Error) -> const u8[:] {
    match err {
        Ok => { return "Ok"; },
        InvalidPath => { return "InvalidPath"; },
        TraversalEscape => { return "TraversalEscape"; },
        PathTooLong => { return "PathTooLong"; },
        NestingTooDeep => { return "NestingTooDeep"; },
        ReservedName => { return "ReservedName"; },
        ForbiddenChar => { return "ForbiddenChar"; },
        ControlByte => { return "ControlByte"; },
        TrailingDotOrSpace => { return "TrailingDotOrSpace"; },
        BufferTooSmall => { return "BufferTooSmall"; },
    }
}

// Controls whether `normalize` preserves leading `..` segments or rejects escapes above root.
enum ConfineMode {
    AllowParent,
    Strict,
}

// Zero-copy byte span referencing a caller-owned buffer.
struct StrSpan {
    off: u32 = 0,
    len: u32 = 0,
}

// Extracted query and fragment spans from a raw manifest asset path.
struct AssetParts {
    query: StrSpan = StrSpan { .. },
    frag:  StrSpan = StrSpan { .. },
}

// Slices `buf[sp.off .. sp.off + sp.len]` with 64-bit checked bounds; returns empty on overflow.
//
// Example:
//   span_slice("index.html?a=1#top", StrSpan { off: 11, len: 3 }) -> "a=1"
checkfree inline fn span_slice(buf: const u8[:], sp: StrSpan) -> const u8[:] {
    let off = sp.off as i64;
    let len = sp.len as i64;
    let end = off + len;
    guard off >= 0 && len >= 0 && end >= off && end <= buf.len else { return ""; }
    return buf[off..end];
}

checkfree inline fn gp_read_le_u64(data: const u8[:], offset: i64) -> u64 {
    guard offset >= 0 && offset <= data.len - 8 else { return 0; }
    let s = data[offset..offset + 8];
    return s[0]
        | ((s[1] as u64) << 8)
        | ((s[2] as u64) << 16)
        | ((s[3] as u64) << 24)
        | ((s[4] as u64) << 32)
        | ((s[5] as u64) << 40)
        | ((s[6] as u64) << 48)
        | ((s[7] as u64) << 56);
}

// 64-bit SWAR exact per-byte equality mask (sets 0x80 in each matching byte with zero inter-byte borrow).
checkfree inline fn gp_swar_eq_mask(w: u64, b: u8) -> u64 {
    let x = w ^ (0x0101010101010101 * (b as u64));
    return (~(((x & 0x7F7F7F7F7F7F7F7F) + 0x7F7F7F7F7F7F7F7F) | x)) & 0x8080808080808080;
}

// Returns true iff every byte in `w` lies in printable ASCII `0x20..0x7E` (no C0, DEL, or >= 0x80).
checkfree inline fn gp_swar_is_clean_ascii(w: u64) -> bool {
    return ((w | (w - 0x2020202020202020) | (w + 0x0101010101010101)) & 0x8080808080808080) == 0;
}

// Returns true iff all 8 bytes in `w` are printable ASCII `0x20..0x7E` excluding '/', '\', and ':'.
checkfree inline fn gp_swar_is_clean_vfs_seg(w: u64) -> bool {
    if !gp_swar_is_clean_ascii(w) { return false; }
    let bad = gp_swar_eq_mask(w, '/') | gp_swar_eq_mask(w, '\\') | gp_swar_eq_mask(w, ':');
    return bad == 0;
}

// Scans `s[start..end]` forward using 64-bit SWAR for byte `needle`, returning its index or -1.
checkfree inline fn gp_find_byte_swar(s: const u8[:], start: i64, end: i64, needle: u8) -> i64 {
    let n = if end < s.len { end } else { s.len };
    guard start >= 0 && start <= n else { return -1; }
    var i = start;
    while i + 8 <= n {
        let hit = gp_swar_eq_mask(gp_read_le_u64(s, i), needle);
        if hit != 0 {
            return i + (ctz(hit) >> 3);
        }
        i += 8;
    }
    while i >= 0 && i < n {
        if s[i] == needle { return i; }
        i += 1;
    }
    return -1;
}

// Scans `s[0..end]` backward using 64-bit SWAR for byte `needle`, returning its index or -1.
checkfree inline fn gp_rfind_byte_swar(s: const u8[:], end: i64, needle: u8) -> i64 {
    let n = if end < s.len { end } else { s.len };
    guard n > 0 else { return -1; }
    var i = n;
    while i >= 8 {
        let chunk_start = i - 8;
        let hit = gp_swar_eq_mask(gp_read_le_u64(s, chunk_start), needle);
        if hit != 0 {
            return chunk_start + (7 - (clz(hit) >> 3));
        }
        i = chunk_start;
    }
    while i > 0 {
        let prev = i - 1;
        if s[prev] == needle { return prev; }
        i = prev;
    }
    return -1;
}

// Scans `s` forward using 64-bit SWAR for the earliest occurrence of either `b0` or `b1`, or -1.
checkfree inline fn gp_find_pair_swar(s: const u8[:], b0: u8, b1: u8) -> i64 {
    let n = s.len;
    var i: i64 = 0;
    while i + 8 <= n {
        let w = gp_read_le_u64(s, i);
        let hit = gp_swar_eq_mask(w, b0) | gp_swar_eq_mask(w, b1);
        if hit != 0 {
            return i + (ctz(hit) >> 3);
        }
        i += 8;
    }
    while i >= 0 && i < n {
        let c = s[i];
        if c == b0 || c == b1 { return i; }
        i += 1;
    }
    return -1;
}

checkfree inline fn gp_buf_push_u8<B>(out: B&, b: u8) -> bool {
    guard out.len >= 0 && out.len < out.cap else { return false; }
    out.push(b);
    return true;
}

checkfree inline fn gp_buf_push_u8(out: u8[>..]&, b: u8) -> bool {
    out.push(b);
    return true;
}

checkfree inline fn gp_buf_push<B>(out: B&, b: u8) -> bool {
    return gp_buf_push_u8(out, b);
}

// Defense(bounds-overflow): Compares s.len against out.cap - out.len before appending into fixed buffers.
// Cost: signed i64 overflow or fixed-buffer push abort on oversized slice appends.
checkfree inline fn gp_buf_append_slice<B>(out: B&, s: const u8[:]) -> bool {
    guard out.len >= 0 && out.len <= out.cap && s.len >= 0 && s.len <= out.cap - out.len else {
        return false;
    }
    out.append(s);
    return true;
}

checkfree inline fn gp_buf_append_slice(out: u8[>..]&, s: const u8[:]) -> bool {
    out.append(s);
    return true;
}

checkfree inline fn gp_buf_append<B>(out: B&, s: const u8[:]) -> bool {
    return gp_buf_append_slice(out, s);
}

checkfree inline fn gp_buf_truncate<B>(out: B&, target_len: i64) {
    while out.len > target_len {
        out.pop();
    }
}
