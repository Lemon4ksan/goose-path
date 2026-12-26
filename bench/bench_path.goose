// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Microbenchmark suite for goose-path (compiled at -O2).
import std;
import os;
import goose_path from "..";

fn sort_i64(xs: i64[:]) {
    let n = xs.len;
    var i: i64 = 1;
    while i < n {
        let key = xs[i];
        var j = i - 1;
        while j >= 0 && j + 1 < n && xs[j] > key {
            xs[j + 1] = xs[j];
            j -= 1;
        }
        let dst = j + 1;
        if dst >= 0 && dst < n {
            xs[dst] = key;
        }
        i += 1;
    }
}

fn median_ns(samples: i64[:]) -> i64 {
    guard samples.len > 0 else { return 0; }
    sort_i64(samples);
    return samples[samples.len / 2];
}

fn emit_bench(name: const u8[:], ops: i64, total_bytes: i64, med_ns: i64, chk: i64) {
    let ns_x100 = (med_ns * 100) / ops;
    let whole = ns_x100 / 100;
    let frac = ns_x100 % 100;
    let pad0: const u8[:] = if frac < 10 { "0" } else { "" };
    let safe_ns = if med_ns > 0 { med_ns } else { 1 };
    let mb_s = (total_bytes * 1000) / safe_ns;
    let ops_k = (ops * 1000000) / safe_ns;
    print(
        "BENCH|goose-path|", name, "|ops=", ops, "|avg_B=", total_bytes / ops,
        "|med_ns=", med_ns, "|ns_op=", whole, ".", pad0, frac,
        "|MB_s=", mb_s, "|Kops_s=", ops_k, "|chk=", chk, "\n",
    );
}

fn main() {
    let paths: const u8[:][12] = [
        "manifest.json",
        "js/background.js",
        "assets/icons/icon-128.png",
        "src/components/settings/profile/account_panel.tsx",
        "node_modules/lodash-es/internal/baseCloneDeepWith.js",
        "locales/en_US/messages.json",
        "styles/themes/dark/variables.module.css",
        "static/vendor/wasm/parser_runtime_v2.wasm",
        "deep/a/b/c/d/e/f/g/h/index.html",
        "content/scripts/inject_frame_observer.js",
        "rulesets/main/easylist_general_block.json",
        "reports/2026/12/summary_metrics_final.jsonl",
    ];
    let dirty_paths: const u8[:][8] = [
        "/popup/../ui/./panel.html",
        "./assets/icons/../images/./logo.svg",
        "src/a/b/../../c/d/./e.js",
        "/options/pages/../index.html",
        "lib/sub/../common/./utils/format.js",
        "a/b/c/d/../../../x/y/z.txt",
        "/static/./css/../js/bundle.min.js",
        "deep/nested/dir/../../clean/file.json",
    ];
    let asset_paths: const u8[:][8] = [
        "/options/index.html#settings",
        "./popup/../ui/./panel.html?tab=1#top",
        "assets/scripts/background.js",
        "/icons/icon-128.png?v=2",
        "src/components/dialog/modal.html?mode=dark#confirm",
        "/static/vendor/runtime.wasm",
        "./pages/home.html?lang=en&ref=nav#hero",
        "styles/main.css",
    ];
    let reserved_names: const u8[:][12] = [
        "background.js",
        "manifest.json",
        "index.html",
        "account_panel.tsx",
        "CON.txt",
        "console.js",
        "LPT9.json",
        "profile_settings.json",
        "Nul ",
        "common_utils.js",
        "COM0.txt",
        "styles.module.css",
    ];
    let download_names: const u8[:][8] = [
        "report_2026_final.pdf",
        "archive_release_v2.4.1_linux_x64.tar.gz",
        "../../etc/passwd",
        "C:\\Users\\evil\\CON.txt",
        "quarterly_financial_statement_audited_2026.xlsx",
        "  my<bad>:file*?.txt.  ",
        "photo_vacation_summer_2026_raw.png",
        "screenshot_desktop_window_1920x1080.webp",
    ];

    let rounds: i64 = 11;
    let iters:  i64 = 200000;
    var samples: i64[..16] = [];
    var out:     u8[..256] = [];
    var chk:     i64       = 0;

    var paths_bytes: i64 = 0;
    for &p in paths { paths_bytes += p.len; }
    var dirty_bytes: i64 = 0;
    for &p in dirty_paths { dirty_bytes += p.len; }
    var asset_bytes: i64 = 0;
    for &p in asset_paths { asset_bytes += p.len; }
    var reserved_bytes: i64 = 0;
    for &p in reserved_names { reserved_bytes += p.len; }
    var download_bytes: i64 = 0;
    for &p in download_names { download_bytes += p.len; }

    // 1. is_safe_rel (Zip/VFS entry batch)
    samples.clear();
    chk = 0;
    for _ in rounds {
        let t0 = clock_ns();
        var acc: i64 = 0;
        for _ in iters {
            for &p in paths {
                if goose_path::is_safe_rel(p, 1024) { acc += 1; }
            }
        }
        samples.push(clock_ns() - t0);
        chk += acc;
    }
    emit_bench("is_safe_rel_batch", iters * paths.len, iters * paths_bytes, median_ns(samples[..]), chk);

    // 2. normalize_confined (canonical paths)
    samples.clear();
    chk = 0;
    for _ in rounds {
        let t0 = clock_ns();
        var acc: i64 = 0;
        for _ in iters {
            for &p in paths {
                if goose_path::normalize_confined(p, 1024, out) == goose_path::Error.Ok {
                    acc += out.len;
                }
            }
        }
        samples.push(clock_ns() - t0);
        chk += acc;
    }
    emit_bench("normalize_confined_clean", iters * paths.len, iters * paths_bytes, median_ns(samples[..]), chk);

    // 3. normalize_confined (dirty paths with ./ and ../)
    samples.clear();
    chk = 0;
    for _ in rounds {
        let t0 = clock_ns();
        var acc: i64 = 0;
        for _ in iters {
            for &p in dirty_paths {
                if goose_path::normalize_confined(p, 1024, out) == goose_path::Error.Ok {
                    acc += out.len;
                }
            }
        }
        samples.push(clock_ns() - t0);
        chk += acc;
    }
    emit_bench("normalize_confined_dirty", iters * dirty_paths.len, iters * dirty_bytes, median_ns(samples[..]), chk);

    // 4. normalize_asset
    samples.clear();
    chk = 0;
    for _ in rounds {
        let t0 = clock_ns();
        var acc: i64 = 0;
        for _ in iters {
            for &p in asset_paths {
                let parts, err = goose_path::normalize_asset(p, 1024, out);
                if err == goose_path::Error.Ok {
                    acc += out.len + parts.query.len + parts.frag.len;
                }
            }
        }
        samples.push(clock_ns() - t0);
        chk += acc;
    }
    emit_bench("normalize_asset", iters * asset_paths.len, iters * asset_bytes, median_ns(samples[..]), chk);

    // 5. is_windows_reserved
    samples.clear();
    chk = 0;
    for _ in rounds {
        let t0 = clock_ns();
        var acc: i64 = 0;
        for _ in iters {
            for &n in reserved_names {
                if goose_path::is_windows_reserved(n) { acc += 1; }
            }
        }
        samples.push(clock_ns() - t0);
        chk += acc;
    }
    emit_bench("is_windows_reserved", iters * reserved_names.len, iters * reserved_bytes, median_ns(samples[..]), chk);

    // 6. sanitize_filename
    samples.clear();
    chk = 0;
    for _ in rounds {
        let t0 = clock_ns();
        var acc: i64 = 0;
        for _ in iters {
            for &f in download_names {
                if goose_path::sanitize_filename(f, out) == goose_path::Error.Ok {
                    acc += out.len;
                }
            }
        }
        samples.push(clock_ns() - t0);
        chk += acc;
    }
    emit_bench("sanitize_filename", iters * download_names.len, iters * download_bytes, median_ns(samples[..]), chk);

    // 7. dirname + basename + extname
    samples.clear();
    chk = 0;
    for _ in rounds {
        let t0 = clock_ns();
        var acc: i64 = 0;
        for _ in iters {
            for &p in paths {
                acc += goose_path::dirname(p).len + goose_path::basename(p).len + goose_path::extname(p).len;
            }
        }
        samples.push(clock_ns() - t0);
        chk += acc;
    }
    emit_bench("dirname_basename_extname", iters * paths.len, iters * paths_bytes, median_ns(samples[..]), chk);
}
