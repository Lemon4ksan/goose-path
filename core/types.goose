// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Core error types, confinement modes, zero-copy spans, and bounded buffer helpers for goose-path.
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

// ASCII lowercase conversion for case-insensitive device name matching.
checkfree inline fn ascii_lower(c: u8) -> u8 {
    if c >= 'A' && c <= 'Z' { return c + 32; }
    return c;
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
