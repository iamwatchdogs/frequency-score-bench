mod bench;
mod db;
mod model;
mod profiler;

use std::path::PathBuf;
use std::time::Instant;

use serde::Serialize;

use crate::bench::{
    ContentionResult, DriftRow, FixtureSet, MutationResult, PairFlipCheck, QueryPlanEntry,
    ReadonlyResult, ScenarioResult, SessionResult, capture_query_plans,
    check_pair_flip_and_math_parity, run_contention_suite, run_core_suite, run_drift_audit,
    run_filter_fts_suite, run_mutation_suite, run_outlier_suite, run_pagination_suite,
    run_profile_target, run_readonly_suite, run_session_100,
};
use crate::db::{SyncMode, open_db};
use crate::profiler::{CountingAlloc, HostInfo, sqlite_compile_options};

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

#[derive(Debug, Serialize)]
struct FullReport {
    host: HostInfo,
    sqlite_compile_options: Vec<String>,
    sizes: Vec<usize>,
    pair_flip_check: Option<PairFlipCheck>,
    query_plans: Vec<QueryPlanEntry>,
    core_results: Vec<ScenarioResult>,
    outlier_results: Vec<ScenarioResult>,
    filter_fts_results: Vec<ScenarioResult>,
    pagination_results: Vec<ScenarioResult>,
    mutation_results: Vec<MutationResult>,
    drift_rows: Vec<DriftRow>,
    session_results: Vec<SessionResult>,
    contention_results: Vec<ContentionResult>,
    readonly_results: Vec<ReadonlyResult>,
}

fn parse_sizes(s: &str) -> Vec<usize> {
    s.split(',')
        .filter(|x| !x.trim().is_empty())
        .map(|x| x.trim().parse::<usize>().expect("valid size"))
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut sizes = vec![0usize, 1_000, 10_000, 50_000];
    let mut base_iters = 20usize;
    let mut json_out: Option<PathBuf> = None;
    let mut suite = "all".to_string();
    let mut work_dir = PathBuf::from("target/bench_dbs");
    let mut backend_label = std::env::var("BENCH_BACKEND").unwrap_or_else(|_| "llvm".to_string());
    let mut profile_scenario: Option<String> = None;
    let mut profile_iters = 200usize;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--sizes" => {
                i += 1;
                sizes = parse_sizes(&args[i]);
            }
            "--iters" => {
                i += 1;
                base_iters = args[i].parse().expect("valid iters");
            }
            "--json" => {
                i += 1;
                json_out = Some(PathBuf::from(&args[i]));
            }
            "--suite" => {
                i += 1;
                suite = args[i].clone();
            }
            "--work-dir" => {
                i += 1;
                work_dir = PathBuf::from(&args[i]);
            }
            "--backend" => {
                i += 1;
                backend_label = args[i].clone();
            }
            "--profile" => {
                i += 1;
                profile_scenario = Some(args[i].clone());
            }
            "--profile-iters" => {
                i += 1;
                profile_iters = args[i].parse().expect("valid profile-iters");
            }
            "-h" | "--help" => {
                println!(
                    "Usage: frequency-score-bench [--sizes 0,1000,10000,50000] [--iters 20] [--backend llvm|forge] [--suite all|core|outlier|fts|drift|session|contention|readonly|plans|mutation|pagination] [--json path] [--work-dir path] [--profile a2a|a2c|b1|b5|c1|c2|c3 --profile-iters 200]"
                );
                return;
            }
            other => {
                eprintln!("Unknown arg: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let _ = std::fs::create_dir_all(&work_dir);
    let probe_path = work_dir.join("_probe.sqlite");
    let tmp_conn = open_db(&probe_path, SyncMode::Normal, true);
    let host = HostInfo::capture(&tmp_conn, backend_label);
    let compile_opts = sqlite_compile_options(&tmp_conn);
    drop(tmp_conn);
    for suf in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suf}", probe_path.display()));
    }

    println!(
        "Host: {}/{} ({} CPUs, {}-bit {}-endian) | Backend: {} | SQLite: {} (math={}, fts5={})",
        host.os,
        host.arch,
        host.logical_cpus,
        host.pointer_width,
        host.endian,
        host.compiler_backend,
        host.sqlite_version,
        host.sqlite_math_functions,
        host.sqlite_fts5
    );

    if let Some(scen) = profile_scenario {
        let size = *sizes.last().unwrap_or(&10_000);
        let fx = FixtureSet::build(&work_dir, size);
        run_profile_target(&fx, &scen, profile_iters);
        return;
    }

    let want = |name: &str| suite == "all" || suite.split(',').any(|s| s.trim() == name);

    let mut report = FullReport {
        host,
        sqlite_compile_options: compile_opts,
        sizes: sizes.clone(),
        pair_flip_check: None,
        query_plans: Vec::new(),
        core_results: Vec::new(),
        outlier_results: Vec::new(),
        filter_fts_results: Vec::new(),
        pagination_results: Vec::new(),
        mutation_results: Vec::new(),
        drift_rows: Vec::new(),
        session_results: Vec::new(),
        contention_results: Vec::new(),
        readonly_results: Vec::new(),
    };

    let t_global = Instant::now();
    for &n in &sizes {
        println!("\n=== Building fixtures for N={n} active items (+5% trashed) ===");
        let t_fx = Instant::now();
        let fx = FixtureSet::build(&work_dir, n);
        println!(
            "Fixtures ready in {:.1} ms (total incl. Trash: {})",
            t_fx.elapsed().as_secs_f64() * 1000.0,
            fx.items.len()
        );

        if n >= 10_000 && report.pair_flip_check.is_none() {
            let chk = check_pair_flip_and_math_parity(&fx.items);
            println!(
                "Pair flip check: t0 A={:.4} B={:.4} ({}) | t+7d A={:.4} B={:.4} ({}) | factored max abs diff={:.3e}",
                chk.t0_a_score,
                chk.t0_b_score,
                chk.t0_order,
                chk.t7_a_score,
                chk.t7_b_score,
                chk.t7_order,
                chk.factored_max_abs_diff
            );
            report.pair_flip_check = Some(chk);
        }

        if want("plans") && (n == 10_000 || (sizes.len() == 1 && n == sizes[0])) {
            let plans = capture_query_plans(&fx);
            println!("\n--- EXPLAIN QUERY PLAN (N={n}) ---");
            for p in &plans {
                println!("  [{}]", p.label);
                for line in &p.plan {
                    println!("    {line}");
                }
            }
            report.query_plans.extend(plans);
        }

        if want("core") {
            println!("\n--- Core Matrix (N={n}) ---");
            let res = run_core_suite(&fx, base_iters);
            println!(
                "{:<34} {:<8} {:>9} {:>9} {:>9} {:>8} {:>10} {:>10} {:>9}",
                "Scenario", "Vault", "p50 ms", "p95 ms", "p99 ms", "Changes", "Alloc KB", "WAL Pk KB", "CPU ms"
            );
            for r in &res {
                println!(
                    "{:<34} {:<8} {:>9.3} {:>9.3} {:>9.3} {:>8.0} {:>10.1} {:>10.1} {:>9.2}",
                    r.scenario,
                    r.vault_state,
                    r.timing.p50_us / 1000.0,
                    r.timing.p95_us / 1000.0,
                    r.timing.p99_us / 1000.0,
                    r.total_changes_per_iter,
                    r.per_iter_alloc_bytes / 1024.0,
                    r.wal_bytes_peak as f64 / 1024.0,
                    r.user_cpu_ms_per_iter + r.sys_cpu_ms_per_iter,
                );
            }
            report.core_results.extend(res);
        }

        if want("outlier") && n == 10_000 {
            println!("\n--- Outlier Bodies (2% x 100 KiB overflow pages, N={n}) ---");
            let res = run_outlier_suite(&work_dir, n);
            for r in &res {
                println!(
                    "{:<34} {:>9.3} ms (p95 {:>8.3} ms) | db={:.1} MB | alloc={:.1} KB",
                    r.scenario,
                    r.timing.p50_us / 1000.0,
                    r.timing.p95_us / 1000.0,
                    r.db_bytes_before as f64 / 1024.0 / 1024.0,
                    r.per_iter_alloc_bytes / 1024.0
                );
            }
            report.outlier_results.extend(res);
        }

        if want("fts") && n == 10_000 {
            println!("\n--- Normalized Tag Filter + FTS5 Search-Then-Rank (N={n}) ---");
            let res = run_filter_fts_suite(&work_dir, n);
            for r in &res {
                println!(
                    "{:<34} {:>9.3} ms (p95 {:>8.3} ms) | alloc={:.1} KB",
                    r.scenario,
                    r.timing.p50_us / 1000.0,
                    r.timing.p95_us / 1000.0,
                    r.per_iter_alloc_bytes / 1024.0
                );
            }
            report.filter_fts_results.extend(res);
        }

        if want("pagination") && n >= 10_000 {
            println!("\n--- Pagination (N={n}) ---");
            let res = run_pagination_suite(&fx);
            for r in &res {
                println!(
                    "{:<32} {:<8} {:>9.3} {:>9.3} {:>9.3}",
                    r.scenario,
                    r.vault_state,
                    r.timing.p50_us / 1000.0,
                    r.timing.p95_us / 1000.0,
                    r.timing.p99_us / 1000.0,
                );
            }
            report.pagination_results.extend(res);
        }

        if want("mutation") && n > 0 {
            println!("\n--- Single-Item Mutations (N={n}) ---");
            let res = run_mutation_suite(&fx);
            for r in &res {
                println!(
                    "{:<38} {:>9.1} us (p95 {:>8.1} us, p99 {:>8.1} us) chg={:.1}",
                    r.scenario,
                    r.timing.p50_us,
                    r.timing.p95_us,
                    r.timing.p99_us,
                    r.total_changes_per_iter
                );
            }
            report.mutation_results.extend(res);
        }

        if want("drift") && (n == 10_000 || n == 50_000) {
            println!("\n--- Clock-Drift Staleness Audit for B (N={n}) ---");
            let rows = run_drift_audit(&fx);
            for d in &rows {
                println!(
                    "{:<20} mut={:>4.1}% t20={:>2} t50={:>2} t100={:>2} inv={:>7.4}% rho={:.5} maxJump={}",
                    d.drift_label,
                    d.mutation_pct,
                    d.top20_set_displaced,
                    d.top50_set_displaced,
                    d.top100_set_displaced,
                    d.inversion_pct,
                    d.spearman_rho,
                    d.max_rank_jump
                );
            }
            report.drift_rows.extend(rows);
        }

        if want("session") && (n == 10_000 || n == 50_000) {
            println!("\n--- 100-Turn Session Simulation (N={n}) ---");
            let res = run_session_100(&fx);
            for s in &res {
                println!(
                    "{:<30} wall={:>8.1}ms rd50={:>6.2}ms rd95={:>6.2}ms rd99={:>6.2}ms chg={:>8} walPk={:>7.1}KB",
                    s.strategy,
                    s.total_wall_ms,
                    s.read_p50_us / 1000.0,
                    s.read_p95_us / 1000.0,
                    s.read_p99_us / 1000.0,
                    s.total_changes,
                    s.wal_bytes_peak as f64 / 1024.0
                );
            }
            report.session_results.extend(res);
        }

        if want("contention") && n == 10_000 {
            println!("\n--- Concurrent WAL Reader + Writer (N={n}) ---");
            let res = run_contention_suite(&fx);
            for c in &res {
                println!(
                    "{:<30} rd50={:>6.2}ms rd99={:>6.2}ms wr99={:>6.2}ms wCmt={:>4} rBusy={:>2} wBusy={:>2}",
                    c.strategy,
                    c.reader_timing.p50_us / 1000.0,
                    c.reader_timing.p99_us / 1000.0,
                    c.writer_timing.p99_us / 1000.0,
                    c.writer_commits,
                    c.reader_busy_retries,
                    c.writer_busy_retries
                );
            }
            report.contention_results.extend(res);
        }

        if want("readonly") && n == 10_000 {
            println!("\n--- Read-Only DB Test (N={n}) ---");
            let res = run_readonly_suite(&fx);
            for r in &res {
                println!("  {:<24} ok={:<5} {}", r.strategy, r.ok, r.detail);
            }
            report.readonly_results.extend(res);
        }
    }

    println!(
        "\nCompleted all suites in {:.2} s",
        t_global.elapsed().as_secs_f64()
    );

    if let Some(path) = json_out {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let s = serde_json::to_string_pretty(&report).expect("serialize report");
        std::fs::write(&path, s).expect("write json report");
        println!("Saved JSON report to {}", path.display());
    }
}
