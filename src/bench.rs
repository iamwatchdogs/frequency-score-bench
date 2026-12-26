use std::collections::{HashMap, HashSet};
use std::hint::black_box;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rusqlite::{Connection, ErrorCode, TransactionBehavior, params};
use serde::Serialize;

use crate::db::{
    DbConfig, DecryptedSecret, SchemaMode, SyncMode, copy_db, create_and_seed_db, default_cipher,
    explain_query_plan, fetch_page_cards, load_unlocked_secrets, open_db, open_db_readonly,
};
use crate::model::{
    BASE_NOW_MS, DAY_MS, DECAY_K, FactoredRankMeta, HOUR_MS, ItemKind, RankMeta, Rng, ScoredItem,
    SyntheticItem, UPDATE_HALF_LIFE_MS, VaultCipher, cmp_order, cmp_scored, frequency_score,
    frequency_score_factored, generate_dataset,
};
use crate::profiler::{
    AllocSnapshot, FileSizes, ProcessMetrics, SqliteDbCounters, TimingStats,
    sqlite_has_fts5, sqlite_has_math_functions, wal_checkpoint_truncate,
};

pub const PAGE_SIZE: usize = 50;

#[derive(Debug, Clone, Serialize)]
pub struct ScenarioResult {
    pub scenario: String,
    pub active_items: usize,
    pub vault_state: String,
    pub timing: TimingStats,
    pub per_iter_allocs: f64,
    pub per_iter_alloc_bytes: f64,
    pub peak_rust_live_bytes: i64,
    pub user_cpu_ms_per_iter: f64,
    pub sys_cpu_ms_per_iter: f64,
    pub max_rss_bytes: u64,
    pub total_changes_per_iter: f64,
    pub cache_hits_per_iter: f64,
    pub cache_misses_per_iter: f64,
    pub cache_writes_per_iter: f64,
    pub db_bytes_before: u64,
    pub wal_bytes_peak: u64,
    pub db_bytes_after_ckpt: u64,
    pub sqlite_mem_used_bytes: i64,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriftRow {
    pub active_items: usize,
    pub drift_label: String,
    pub drift_ms: i64,
    pub mutation_pct: f64,
    pub top20_pos_mismatch: usize,
    pub top20_set_displaced: usize,
    pub top50_pos_mismatch: usize,
    pub top50_set_displaced: usize,
    pub top100_pos_mismatch: usize,
    pub top100_set_displaced: usize,
    pub full_inversions: u64,
    pub inversion_pct: f64,
    pub spearman_rho: f64,
    pub max_rank_jump: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionResult {
    pub strategy: String,
    pub active_items: usize,
    pub vault_state: String,
    pub total_turns: usize,
    pub total_wall_ms: f64,
    pub read_p50_us: f64,
    pub read_p95_us: f64,
    pub read_p99_us: f64,
    pub write_p50_us: f64,
    pub write_p95_us: f64,
    pub user_cpu_ms: f64,
    pub sys_cpu_ms: f64,
    pub total_changes: i64,
    pub db_bytes_start: u64,
    pub wal_bytes_peak: u64,
    pub db_bytes_end_ckpt: u64,
    pub total_allocs: u64,
    pub total_alloc_bytes: u64,
    pub max_rss_bytes: u64,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContentionResult {
    pub strategy: String,
    pub active_items: usize,
    pub reader_iters: usize,
    pub writer_commits: usize,
    pub reader_timing: TimingStats,
    pub writer_timing: TimingStats,
    pub reader_errors: usize,
    pub writer_errors: usize,
    pub writer_busy_retries: usize,
    pub reader_busy_retries: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadonlyResult {
    pub strategy: String,
    pub active_items: usize,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct QueryPlanEntry {
    pub label: String,
    pub sql: String,
    pub plan: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MutationResult {
    pub scenario: String,
    pub active_items: usize,
    pub timing: TimingStats,
    pub total_changes_per_iter: f64,
    pub per_iter_alloc_bytes: f64,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairFlipCheck {
    pub t0_a_score: f64,
    pub t0_b_score: f64,
    pub t0_order: String,
    pub t7_a_score: f64,
    pub t7_b_score: f64,
    pub t7_order: String,
    pub factored_max_abs_diff: f64,
}

pub struct FixtureSet {
    pub dir: std::path::PathBuf,
    pub active_count: usize,
    pub items: Vec<SyntheticItem>,
    pub persisted_idx_db: std::path::PathBuf,
    pub persisted_noidx_db: std::path::PathBuf,
    pub dynamic_cov_db: std::path::PathBuf,
    pub dynamic_plain_db: std::path::PathBuf,
}

impl FixtureSet {
    pub fn build(dir: &Path, active_count: usize) -> Self {
        std::fs::create_dir_all(dir).expect("create fixture dir");
        let items = generate_dataset(active_count, 0x57A5_4F00_0000_0000 ^ active_count as u64, false);
        let mk = |name: &str, schema: SchemaMode| {
            let p = dir.join(format!("master_{active_count}_{name}.sqlite"));
            let mut cipher = default_cipher();
            let cfg = DbConfig {
                schema,
                sync: SyncMode::Normal,
                secure_delete: true,
                with_fts_and_tags: false,
            };
            let conn = create_and_seed_db(&p, &items, &cfg, &mut cipher, BASE_NOW_MS);
            drop(conn);
            p
        };
        Self {
            dir: dir.to_path_buf(),
            active_count,
            persisted_idx_db: mk("persisted_idx", SchemaMode::PersistedIndexed),
            persisted_noidx_db: mk("persisted_noidx", SchemaMode::PersistedUnindexed),
            dynamic_cov_db: mk("dynamic_cov", SchemaMode::DynamicCovering),
            dynamic_plain_db: mk("dynamic_plain", SchemaMode::DynamicPlain),
            items,
        }
    }

    pub fn work_copy(&self, master: &Path, tag: &str) -> std::path::PathBuf {
        let p = self.dir.join(format!("work_{}_{tag}.sqlite", self.active_count));
        copy_db(master, &p);
        p
    }
}

fn measure_loop<F>(
    name: &str,
    active_items: usize,
    vault_state: &str,
    db_path: &Path,
    conn: &mut Connection,
    warmup: usize,
    iters: usize,
    notes: &str,
    mut f: F,
) -> ScenarioResult
where
    F: FnMut(&mut Connection, usize) -> usize,
{
    for w in 0..warmup {
        black_box(f(conn, w));
    }
    wal_checkpoint_truncate(conn);
    let size_before = FileSizes::capture(db_path);
    let sql_before = SqliteDbCounters::capture(conn, true);
    AllocSnapshot::reset_peak();
    let alloc_before = AllocSnapshot::capture();
    let pm_before = ProcessMetrics::capture();

    let mut samples = Vec::with_capacity(iters);
    let mut wal_peak = size_before.wal_bytes;
    for i in 0..iters {
        let t0 = Instant::now();
        let out = f(conn, warmup + i);
        let dt = t0.elapsed().as_secs_f64() * 1_000_000.0;
        black_box(out);
        samples.push(dt);
        let wal_now = FileSizes::capture(db_path).wal_bytes;
        if wal_now > wal_peak {
            wal_peak = wal_now;
        }
    }

    let pm_after = ProcessMetrics::capture();
    let alloc_after = AllocSnapshot::capture();
    let sql_after = SqliteDbCounters::capture(conn, false);

    let alloc_d = alloc_after.delta(alloc_before);
    let pm_d = pm_after.delta(pm_before);
    let changes_d = sql_after.delta_changes(sql_before);

    wal_checkpoint_truncate(conn);
    let size_after = FileSizes::capture(db_path);
    let it = iters.max(1) as f64;

    ScenarioResult {
        scenario: name.to_string(),
        active_items,
        vault_state: vault_state.to_string(),
        timing: TimingStats::from_samples_us(samples),
        per_iter_allocs: (alloc_d.allocs as f64) / it,
        per_iter_alloc_bytes: (alloc_d.bytes_allocated as f64) / it,
        peak_rust_live_bytes: alloc_d.peak_live_bytes,
        user_cpu_ms_per_iter: (pm_d.user_us as f64) / 1000.0 / it,
        sys_cpu_ms_per_iter: (pm_d.sys_us as f64) / 1000.0 / it,
        max_rss_bytes: pm_after.max_rss_bytes,
        total_changes_per_iter: (changes_d as f64) / it,
        cache_hits_per_iter: (sql_after.cache_hit as f64) / it,
        cache_misses_per_iter: (sql_after.cache_miss as f64) / it,
        cache_writes_per_iter: (sql_after.cache_write as f64) / it,
        db_bytes_before: size_before.db_bytes,
        wal_bytes_peak: wal_peak,
        db_bytes_after_ckpt: size_after.db_bytes,
        sqlite_mem_used_bytes: sql_after.mem_used_bytes,
        notes: notes.to_string(),
    }
}

fn refresh_persisted_scores_batched(
    conn: &mut Connection,
    now_ms: i64,
    only_if_changed: bool,
    unlocked_secrets: Option<&mut HashMap<String, DecryptedSecret>>,
    cipher: Option<&mut VaultCipher>,
) {
    let tx = conn.transaction().expect("refresh tx");
    let plain_rows: Vec<(String, i64, i64, f64)> = {
        let mut stmt = tx
            .prepare_cached(
                "SELECT id, usage_count, updated_at, frequency_score
                 FROM items
                 WHERE deleted_at IS NULL AND kind IN (0, 1)",
            )
            .expect("select plain");
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .expect("query plain");
        rows.map(|r| r.expect("plain row")).collect()
    };

    {
        let mut upd = if only_if_changed {
            tx.prepare_cached(
                "UPDATE items SET frequency_score = ?1 WHERE id = ?2 AND frequency_score != ?1",
            )
        } else {
            tx.prepare_cached("UPDATE items SET frequency_score = ?1 WHERE id = ?2")
        }
        .expect("prepare upd plain");
        for (id, usage, updated_at, old_score) in plain_rows {
            let s = frequency_score(usage as u64, updated_at, now_ms);
            if !only_if_changed || (s - old_score).abs() > 0.0 {
                upd.execute(params![s, id]).expect("update plain score");
            }
        }
    }

    if let (Some(sec_map), Some(c)) = (unlocked_secrets, cipher) {
        let mut upd_sec = tx
            .prepare_cached(
                "UPDATE items SET secret_nonce = ?1, secret_ciphertext = ?2 WHERE id = ?3",
            )
            .expect("prepare upd secret");
        for (id, sec) in sec_map.iter_mut() {
            let s = frequency_score(sec.payload.usage_count, sec.updated_at_ms, now_ms);
            if !only_if_changed || sec.payload.frequency_score != Some(s) {
                sec.payload.frequency_score = Some(s);
                let (nonce, ct) = c.encrypt_secret(id, &sec.payload);
                upd_sec
                    .execute(params![&nonce[..], &ct[..], id])
                    .expect("update secret");
            }
        }
    }
    tx.commit().expect("commit refresh");
}

/// Worst-case A: re-reads & decrypts every secret from SQLite before updating & re-encrypting.
fn refresh_persisted_scores_redecrypt_from_db(
    conn: &mut Connection,
    now_ms: i64,
    cipher: &mut VaultCipher,
) {
    let tx = conn.transaction().expect("refresh tx");
    let plain_rows: Vec<(String, i64, i64)> = {
        let mut stmt = tx
            .prepare_cached(
                "SELECT id, usage_count, updated_at
                 FROM items
                 WHERE deleted_at IS NULL AND kind IN (0, 1)",
            )
            .expect("select plain");
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .expect("query plain")
            .map(|r| r.expect("plain row"))
            .collect()
    };
    let sec_rows: Vec<(String, i64, Vec<u8>, Vec<u8>)> = {
        let mut stmt = tx
            .prepare_cached(
                "SELECT id, updated_at, secret_nonce, secret_ciphertext
                 FROM items
                 WHERE deleted_at IS NULL AND kind = 2",
            )
            .expect("select sec");
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .expect("query sec")
            .map(|r| r.expect("sec row"))
            .collect()
    };
    {
        let mut upd = tx
            .prepare_cached("UPDATE items SET frequency_score = ?1 WHERE id = ?2")
            .expect("upd plain");
        for (id, usage, updated_at) in plain_rows {
            let s = frequency_score(usage as u64, updated_at, now_ms);
            upd.execute(params![s, id]).expect("update plain");
        }
    }
    {
        let mut upd_sec = tx
            .prepare_cached(
                "UPDATE items SET secret_nonce = ?1, secret_ciphertext = ?2 WHERE id = ?3",
            )
            .expect("upd sec");
        for (id, updated_at, nonce, ct) in sec_rows {
            let mut payload = cipher.decrypt_secret(&id, &nonce, &ct);
            payload.frequency_score = Some(frequency_score(payload.usage_count, updated_at, now_ms));
            let (new_nonce, new_ct) = cipher.encrypt_secret(&id, &payload);
            upd_sec
                .execute(params![&new_nonce[..], &new_ct[..], id])
                .expect("update sec");
        }
    }
    tx.commit().expect("commit");
}

fn refresh_persisted_scores_naive_per_row(
    conn: &Connection,
    now_ms: i64,
    unlocked_secrets: Option<&mut HashMap<String, DecryptedSecret>>,
    cipher: Option<&mut VaultCipher>,
) {
    let plain_rows: Vec<(String, i64, i64)> = {
        let mut stmt = conn
            .prepare_cached(
                "SELECT id, usage_count, updated_at
                 FROM items
                 WHERE deleted_at IS NULL AND kind IN (0, 1)",
            )
            .expect("select plain");
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .expect("query plain");
        rows.map(|r| r.expect("plain row")).collect()
    };

    let mut upd = conn
        .prepare_cached("UPDATE items SET frequency_score = ?1 WHERE id = ?2")
        .expect("upd plain");
    for (id, usage, updated_at) in plain_rows {
        let s = frequency_score(usage as u64, updated_at, now_ms);
        upd.execute(params![s, id]).expect("update plain");
    }

    if let (Some(sec_map), Some(c)) = (unlocked_secrets, cipher) {
        let mut upd_sec = conn
            .prepare_cached(
                "UPDATE items SET secret_nonce = ?1, secret_ciphertext = ?2 WHERE id = ?3",
            )
            .expect("upd secret");
        for (id, sec) in sec_map.iter_mut() {
            let s = frequency_score(sec.payload.usage_count, sec.updated_at_ms, now_ms);
            sec.payload.frequency_score = Some(s);
            let (nonce, ct) = c.encrypt_secret(id, &sec.payload);
            upd_sec
                .execute(params![&nonce[..], &ct[..], id])
                .expect("update secret");
        }
    }
}

fn query_persisted_page(
    conn: &Connection,
    limit: usize,
    offset: usize,
    unlocked_secrets: Option<&HashMap<String, DecryptedSecret>>,
) -> Vec<String> {
    match unlocked_secrets {
        None => {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id FROM items
                     WHERE deleted_at IS NULL AND kind IN (0, 1)
                     ORDER BY pinned DESC, frequency_score DESC, updated_at DESC, id ASC
                     LIMIT ?1 OFFSET ?2",
                )
                .expect("prepare persisted query");
            let rows = stmt
                .query_map(params![limit as i64, offset as i64], |r| r.get::<_, String>(0))
                .expect("query persisted");
            rows.map(|r| r.expect("id")).collect()
        }
        Some(sec_map) => {
            let need = offset + limit;
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id, pinned, frequency_score, updated_at FROM items
                     WHERE deleted_at IS NULL AND kind IN (0, 1)
                     ORDER BY pinned DESC, frequency_score DESC, updated_at DESC, id ASC
                     LIMIT ?1",
                )
                .expect("prepare persisted merge query");
            let mut combined: Vec<ScoredItem> = Vec::with_capacity(need + sec_map.len());
            let rows = stmt
                .query_map(params![need as i64], |r| {
                    Ok(ScoredItem {
                        id: r.get(0)?,
                        pinned: r.get::<_, i64>(1)? != 0,
                        score: r.get(2)?,
                        updated_at_ms: r.get(3)?,
                    })
                })
                .expect("query persisted merge");
            for r in rows {
                combined.push(r.expect("scored plain"));
            }
            for sec in sec_map.values() {
                combined.push(ScoredItem {
                    id: sec.id.clone(),
                    pinned: sec.payload.pinned,
                    score: sec.payload.frequency_score.unwrap_or(0.0),
                    updated_at_ms: sec.updated_at_ms,
                });
            }
            if combined.len() > need {
                combined.select_nth_unstable_by(need, cmp_scored);
                combined.truncate(need);
            }
            combined.sort_unstable_by(cmp_scored);
            combined
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|x| x.id)
                .collect()
        }
    }
}

fn query_sql_udf_page(
    conn: &Connection,
    now_ms: i64,
    limit: usize,
    offset: usize,
    unlocked_secrets: Option<&HashMap<String, DecryptedSecret>>,
) -> Vec<String> {
    match unlocked_secrets {
        None => {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id FROM items
                     WHERE deleted_at IS NULL AND kind IN (0, 1)
                     ORDER BY pinned DESC,
                              freq_score(usage_count, updated_at, ?1) DESC,
                              updated_at DESC,
                              id ASC
                     LIMIT ?2 OFFSET ?3",
                )
                .expect("prepare sql udf");
            stmt.query_map(params![now_ms, limit as i64, offset as i64], |r| {
                r.get::<_, String>(0)
            })
            .expect("query sql udf")
            .map(|r| r.expect("id"))
            .collect()
        }
        Some(sec_map) => {
            let need = offset + limit;
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id, pinned,
                            freq_score(usage_count, updated_at, ?1) AS fscore,
                            updated_at
                     FROM items
                     WHERE deleted_at IS NULL AND kind IN (0, 1)
                     ORDER BY pinned DESC, fscore DESC, updated_at DESC, id ASC
                     LIMIT ?2",
                )
                .expect("prepare sql udf merge");
            let mut combined: Vec<ScoredItem> = Vec::with_capacity(need + sec_map.len());
            for r in stmt
                .query_map(params![now_ms, need as i64], |r| {
                    Ok(ScoredItem {
                        id: r.get(0)?,
                        pinned: r.get::<_, i64>(1)? != 0,
                        score: r.get(2)?,
                        updated_at_ms: r.get(3)?,
                    })
                })
                .expect("query sql udf merge")
            {
                combined.push(r.expect("scored"));
            }
            for sec in sec_map.values() {
                combined.push(ScoredItem {
                    id: sec.id.clone(),
                    pinned: sec.payload.pinned,
                    score: frequency_score(sec.payload.usage_count, sec.updated_at_ms, now_ms),
                    updated_at_ms: sec.updated_at_ms,
                });
            }
            if combined.len() > need {
                combined.select_nth_unstable_by(need, cmp_scored);
                combined.truncate(need);
            }
            combined.sort_unstable_by(cmp_scored);
            combined
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|x| x.id)
                .collect()
        }
    }
}

fn query_sql_native_math_page(
    conn: &Connection,
    now_ms: i64,
    limit: usize,
    offset: usize,
    unlocked_secrets: Option<&HashMap<String, DecryptedSecret>>,
) -> Vec<String> {
    match unlocked_secrets {
        None => {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id FROM items
                     WHERE deleted_at IS NULL AND kind IN (0, 1)
                     ORDER BY pinned DESC,
                              (ln(1.0 + usage_count) + exp(-0.6931471805599453 * max(0, ?1 - updated_at) / ?2)) DESC,
                              updated_at DESC,
                              id ASC
                     LIMIT ?3 OFFSET ?4",
                )
                .expect("prepare sql math");
            stmt.query_map(
                params![now_ms, UPDATE_HALF_LIFE_MS, limit as i64, offset as i64],
                |r| r.get::<_, String>(0),
            )
            .expect("query sql math")
            .map(|r| r.expect("id"))
            .collect()
        }
        Some(sec_map) => {
            let need = offset + limit;
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id, pinned,
                            (ln(1.0 + usage_count) + exp(-0.6931471805599453 * max(0, ?1 - updated_at) / ?2)) AS fscore,
                            updated_at
                     FROM items
                     WHERE deleted_at IS NULL AND kind IN (0, 1)
                     ORDER BY pinned DESC, fscore DESC, updated_at DESC, id ASC
                     LIMIT ?3",
                )
                .expect("prepare sql math merge");
            let mut combined: Vec<ScoredItem> = Vec::with_capacity(need + sec_map.len());
            for r in stmt
                .query_map(params![now_ms, UPDATE_HALF_LIFE_MS, need as i64], |r| {
                    Ok(ScoredItem {
                        id: r.get(0)?,
                        pinned: r.get::<_, i64>(1)? != 0,
                        score: r.get(2)?,
                        updated_at_ms: r.get(3)?,
                    })
                })
                .expect("query sql math merge")
            {
                combined.push(r.expect("scored"));
            }
            for sec in sec_map.values() {
                combined.push(ScoredItem {
                    id: sec.id.clone(),
                    pinned: sec.payload.pinned,
                    score: frequency_score(sec.payload.usage_count, sec.updated_at_ms, now_ms),
                    updated_at_ms: sec.updated_at_ms,
                });
            }
            if combined.len() > need {
                combined.select_nth_unstable_by(need, cmp_scored);
                combined.truncate(need);
            }
            combined.sort_unstable_by(cmp_scored);
            combined
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|x| x.id)
                .collect()
        }
    }
}

fn fetch_plain_rank_meta(conn: &Connection) -> Vec<RankMeta> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT id, pinned, usage_count, updated_at
             FROM items
             WHERE deleted_at IS NULL AND kind IN (0, 1)",
        )
        .expect("prepare rank meta");
    stmt.query_map([], |r| {
        Ok(RankMeta {
            id: r.get(0)?,
            pinned: r.get::<_, i64>(1)? != 0,
            usage_count: r.get::<_, i64>(2)? as u64,
            updated_at_ms: r.get(3)?,
        })
    })
    .expect("query rank meta")
    .map(|r| r.expect("rank meta row"))
    .collect()
}

fn rank_dynamic_ids(
    plain: &[RankMeta],
    secrets: Option<&HashMap<String, DecryptedSecret>>,
    now_ms: i64,
    top_k: Option<usize>,
) -> Vec<String> {
    let sec_len = secrets.map_or(0, |m| m.len());
    let mut scored = Vec::with_capacity(plain.len() + sec_len);
    for m in plain {
        scored.push(ScoredItem {
            id: m.id.clone(),
            pinned: m.pinned,
            score: frequency_score(m.usage_count, m.updated_at_ms, now_ms),
            updated_at_ms: m.updated_at_ms,
        });
    }
    if let Some(sec_map) = secrets {
        for sec in sec_map.values() {
            scored.push(ScoredItem {
                id: sec.id.clone(),
                pinned: sec.payload.pinned,
                score: frequency_score(sec.payload.usage_count, sec.updated_at_ms, now_ms),
                updated_at_ms: sec.updated_at_ms,
            });
        }
    }
    if let Some(k) = top_k {
        if k > 0 && scored.len() > k {
            scored.select_nth_unstable_by(k, cmp_scored);
            scored.truncate(k);
        } else if k == 0 {
            return Vec::new();
        }
    }
    scored.sort_unstable_by(cmp_scored);
    scored.into_iter().map(|s| s.id).collect()
}

fn rank_dynamic_indices(meta: &[RankMeta], now_ms: i64, top_k: Option<usize>) -> Vec<String> {
    let mut scored: Vec<(usize, bool, f64, i64)> = Vec::with_capacity(meta.len());
    for (i, m) in meta.iter().enumerate() {
        scored.push((
            i,
            m.pinned,
            frequency_score(m.usage_count, m.updated_at_ms, now_ms),
            m.updated_at_ms,
        ));
    }
    let cmp = |a: &(usize, bool, f64, i64), b: &(usize, bool, f64, i64)| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.total_cmp(&a.2))
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| meta[a.0].id.cmp(&meta[b.0].id))
    };
    if let Some(k) = top_k {
        if k > 0 && scored.len() > k {
            scored.select_nth_unstable_by(k, cmp);
            scored.truncate(k);
        } else if k == 0 {
            return Vec::new();
        }
    }
    scored.sort_unstable_by(cmp);
    scored.into_iter().map(|x| meta[x.0].id.clone()).collect()
}

fn rank_dynamic_factored(
    meta: &[FactoredRankMeta],
    epoch_ms: i64,
    now_ms: i64,
    top_k: Option<usize>,
) -> Vec<String> {
    let now_factor = (-DECAY_K * ((now_ms - epoch_ms) as f64)).exp();
    let mut scored: Vec<(usize, bool, f64, i64)> = Vec::with_capacity(meta.len());
    for (i, m) in meta.iter().enumerate() {
        scored.push((
            i,
            m.pinned,
            frequency_score_factored(
                m.log1p_usage,
                m.base_recency,
                m.updated_at_ms,
                now_ms,
                now_factor,
            ),
            m.updated_at_ms,
        ));
    }
    let cmp = |a: &(usize, bool, f64, i64), b: &(usize, bool, f64, i64)| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.total_cmp(&a.2))
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| meta[a.0].id.cmp(&meta[b.0].id))
    };
    if let Some(k) = top_k {
        if k > 0 && scored.len() > k {
            scored.select_nth_unstable_by(k, cmp);
            scored.truncate(k);
        } else if k == 0 {
            return Vec::new();
        }
    }
    scored.sort_unstable_by(cmp);
    scored.into_iter().map(|x| meta[x.0].id.clone()).collect()
}

fn build_memcache(
    plain: &[RankMeta],
    secrets: Option<&HashMap<String, DecryptedSecret>>,
) -> Vec<RankMeta> {
    let mut v = Vec::with_capacity(plain.len() + secrets.map_or(0, |m| m.len()));
    v.extend_from_slice(plain);
    if let Some(sec_map) = secrets {
        for sec in sec_map.values() {
            v.push(RankMeta {
                id: sec.id.clone(),
                pinned: sec.payload.pinned,
                usage_count: sec.payload.usage_count,
                updated_at_ms: sec.updated_at_ms,
            });
        }
    }
    v
}

pub fn run_core_suite(fx: &FixtureSet, base_iters: usize) -> Vec<ScenarioResult> {
    let n = fx.active_count;
    let mut results = Vec::new();
    let iters = match n {
        0 | 1_000 => base_iters.max(25),
        10_000 => base_iters.max(15),
        _ => base_iters.min(10).max(5),
    };
    let naive_iters = match n {
        0 => 5,
        1_000 => 6,
        10_000 => 2,
        _ => 1,
    };
    let warmup_std = if n >= 50_000 { 1 } else { 3 };

    // A1: Spec-naive per-row UPDATE + re-encrypt
    {
        let p = fx.work_copy(&fx.persisted_idx_db, "a1");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        let mut cipher = default_cipher();
        let mut secrets = load_unlocked_secrets(&conn, &cipher);
        results.push(measure_loop(
            "A1_naive_per_row_update_reenc",
            n,
            "unlocked",
            &p,
            &mut conn,
            0,
            naive_iters,
            "per-row autocommit UPDATE + XChaCha20-Poly1305 re-encrypt, indexed, secure_delete=ON",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                refresh_persisted_scores_naive_per_row(conn, now, Some(&mut secrets), Some(&mut cipher));
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, Some(&secrets));
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    // A2a variants: NORMAL, FULL, FULLFSYNC (macOS true disk barrier), secure_delete=OFF
    for (label, sync, sec_del, notes) in [
        ("A2a_batched_idx_reenc_normal", SyncMode::Normal, true, "single tx UPDATE + re-encrypt, indexed, sync=NORMAL, secure_delete=ON"),
        ("A2a_batched_idx_reenc_syncFULL", SyncMode::Full, true, "single tx UPDATE + re-encrypt, indexed, sync=FULL, secure_delete=ON"),
        ("A2a_batched_idx_reenc_fullfsync", SyncMode::FullFsync, true, "single tx UPDATE + re-encrypt, indexed, sync=FULL + fullfsync=ON (true F_FULLFSYNC on macOS)"),
        ("A2a_batched_idx_reenc_secDelOFF", SyncMode::Normal, false, "single tx UPDATE + re-encrypt, indexed, sync=NORMAL, secure_delete=OFF"),
    ] {
        let p = fx.work_copy(&fx.persisted_idx_db, label);
        let mut conn = open_db(&p, sync, sec_del);
        let mut cipher = default_cipher();
        let mut secrets = load_unlocked_secrets(&conn, &cipher);
        let run_iters = if sync == SyncMode::FullFsync && n >= 10_000 { iters.min(5) } else { iters };
        results.push(measure_loop(
            label,
            n,
            "unlocked",
            &p,
            &mut conn,
            if sync == SyncMode::FullFsync { 1 } else { warmup_std },
            run_iters,
            notes,
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                refresh_persisted_scores_batched(conn, now, false, Some(&mut secrets), Some(&mut cipher));
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, Some(&secrets));
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    // A2a worst-case: re-read & decrypt secrets from SQLite before re-encrypting
    {
        let p = fx.work_copy(&fx.persisted_idx_db, "a2a_redec");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        let mut cipher = default_cipher();
        let secrets = load_unlocked_secrets(&conn, &cipher);
        results.push(measure_loop(
            "A2a_batched_redecrypt_from_db",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters,
            "single tx UPDATE plain + re-read/decrypt/re-encrypt every secret from SQLite",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                refresh_persisted_scores_redecrypt_from_db(conn, now, &mut cipher);
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, Some(&secrets));
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    // A2b: NO score index
    {
        let p = fx.work_copy(&fx.persisted_noidx_db, "a2b");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        let mut cipher = default_cipher();
        let mut secrets = load_unlocked_secrets(&conn, &cipher);
        results.push(measure_loop(
            "A2b_batched_noidx_reenc",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters,
            "single tx UPDATE + re-encrypt, NO score index (temp B-tree sort)",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                refresh_persisted_scores_batched(conn, now, false, Some(&mut secrets), Some(&mut cipher));
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, Some(&secrets));
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    // A2c locked & split
    {
        let p = fx.work_copy(&fx.persisted_idx_db, "a2c");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        results.push(measure_loop(
            "A2c_batched_idx_locked",
            n,
            "locked",
            &p,
            &mut conn,
            warmup_std,
            iters,
            "single tx UPDATE plain items only (vault locked)",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                refresh_persisted_scores_batched(conn, now, false, None, None);
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, None);
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
        let cipher = default_cipher();
        let mut secrets = load_unlocked_secrets(&conn, &cipher);
        results.push(measure_loop(
            "A2c_split_no_secret_reenc",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters,
            "single tx UPDATE plain scores only; secret scores recomputed in RAM",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                refresh_persisted_scores_batched(conn, now, false, None, None);
                for sec in secrets.values_mut() {
                    sec.payload.frequency_score =
                        Some(frequency_score(sec.payload.usage_count, sec.updated_at_ms, now));
                }
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, Some(&secrets));
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    // A2d: same timestamp noop guard
    {
        let p = fx.work_copy(&fx.persisted_idx_db, "a2d");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        let mut cipher = default_cipher();
        let mut secrets = load_unlocked_secrets(&conn, &cipher);
        results.push(measure_loop(
            "A2d_batched_same_timestamp_noop",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters,
            "frozen now_ms; checks every row and skips unchanged UPDATEs",
            |conn, _| {
                refresh_persisted_scores_batched(conn, BASE_NOW_MS, true, Some(&mut secrets), Some(&mut cipher));
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, Some(&secrets));
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    // A5: eager full-body fetch
    {
        let p = fx.work_copy(&fx.dynamic_cov_db, "a5");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        results.push(measure_loop(
            "A5_eager_body_fetch_and_sort",
            n,
            "locked",
            &p,
            &mut conn,
            warmup_std,
            iters,
            "SELECT full body before sorting (anti-pattern control)",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT id, pinned, usage_count, updated_at, body
                         FROM items WHERE deleted_at IS NULL AND kind IN (0, 1)",
                    )
                    .expect("eager prepare");
                let mut rows: Vec<(String, bool, f64, i64, String)> = stmt
                    .query_map([], |r| {
                        let id: String = r.get(0)?;
                        let pinned = r.get::<_, i64>(1)? != 0;
                        let usage: i64 = r.get(2)?;
                        let updated_at: i64 = r.get(3)?;
                        let body: String = r.get(4)?;
                        Ok((
                            id,
                            pinned,
                            frequency_score(usage as u64, updated_at, now),
                            updated_at,
                            body,
                        ))
                    })
                    .expect("eager query")
                    .map(|r| r.expect("eager row"))
                    .collect();
                rows.sort_unstable_by(|a, b| cmp_order(a.1, a.2, a.3, &a.0, b.1, b.2, b.3, &b.0));
                rows.truncate(PAGE_SIZE);
                black_box(rows.iter().map(|r| r.4.len()).sum::<usize>())
            },
        ));
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    // B1 locked/unlocked
    {
        let p = fx.work_copy(&fx.persisted_idx_db, "b1");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        results.push(measure_loop(
            "B1_mutation_only_idx",
            n,
            "locked",
            &p,
            &mut conn,
            warmup_std,
            iters * 2,
            "zero writes; indexed SQL ORDER BY (stale on clock drift)",
            |conn, _| {
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, None);
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
        let cipher = default_cipher();
        let secrets = load_unlocked_secrets(&conn, &cipher);
        results.push(measure_loop(
            "B1_mutation_only_idx",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters * 2,
            "zero writes; indexed plain top-50 + in-memory secret merge (stale on clock drift)",
            |conn, _| {
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, Some(&secrets));
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    // B2 locked/unlocked
    {
        let p = fx.work_copy(&fx.persisted_noidx_db, "b2");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        results.push(measure_loop(
            "B2_mutation_only_noidx",
            n,
            "locked",
            &p,
            &mut conn,
            warmup_std,
            iters,
            "zero writes; no score index, temp B-tree sort (stale on clock drift)",
            |conn, _| {
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, None);
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
        let cipher = default_cipher();
        let secrets = load_unlocked_secrets(&conn, &cipher);
        results.push(measure_loop(
            "B2_mutation_only_noidx",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters,
            "zero writes; no score index + secret merge (stale on clock drift)",
            |conn, _| {
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, Some(&secrets));
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    // B5 scalar UDF (+ native C math if compiled with SQLITE_ENABLE_MATH_FUNCTIONS)
    {
        let p = fx.work_copy(&fx.dynamic_plain_db, "b5");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        let has_native_math = sqlite_has_math_functions(&conn);
        let cipher = default_cipher();
        let secrets = load_unlocked_secrets(&conn, &cipher);

        results.push(measure_loop(
            "B5_sqlite_scalar_udf",
            n,
            "locked",
            &p,
            &mut conn,
            warmup_std,
            iters,
            "ORDER BY Rust scalar UDF freq_score(u, updated_at, now); zero writes, exact",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                let ids = query_sql_udf_page(conn, now, PAGE_SIZE, 0, None);
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
        results.push(measure_loop(
            "B5_sqlite_scalar_udf",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters,
            "SQLite scalar UDF + in-memory secret merge; zero writes, exact",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                let ids = query_sql_udf_page(conn, now, PAGE_SIZE, 0, Some(&secrets));
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));

        if has_native_math {
            results.push(measure_loop(
                "B5_sqlite_native_math",
                n,
                "locked",
                &p,
                &mut conn,
                warmup_std,
                iters,
                "ORDER BY C ln(1+u)+exp(...) inside SQLite; zero writes, exact",
                |conn, i| {
                    let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                    let ids = query_sql_native_math_page(conn, now, PAGE_SIZE, 0, None);
                    fetch_page_cards(conn, &ids, None).len()
                },
            ));
            results.push(measure_loop(
                "B5_sqlite_native_math",
                n,
                "unlocked",
                &p,
                &mut conn,
                warmup_std,
                iters,
                "SQLite C math ORDER BY + secret merge; zero writes, exact",
                |conn, i| {
                    let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                    let ids = query_sql_native_math_page(conn, now, PAGE_SIZE, 0, Some(&secrets));
                    fetch_page_cards(conn, &ids, Some(&secrets)).len()
                },
            ));
        }
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    // C1 plain & covering
    for (label, master) in [
        ("C1_dynamic_full_sort_plain", &fx.dynamic_plain_db),
        ("C1_dynamic_full_sort_cov", &fx.dynamic_cov_db),
    ] {
        let p = fx.work_copy(master, label);
        let mut conn = open_db(&p, SyncMode::Normal, true);
        results.push(measure_loop(
            label,
            n,
            "locked",
            &p,
            &mut conn,
            warmup_std,
            iters * 2,
            "fetch meta + dynamic compute + full sort + page-50 hydrate",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                let meta = fetch_plain_rank_meta(conn);
                let mut ids = rank_dynamic_ids(&meta, None, now, None);
                ids.truncate(PAGE_SIZE);
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
        let cipher = default_cipher();
        let secrets = load_unlocked_secrets(&conn, &cipher);
        results.push(measure_loop(
            label,
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters * 2,
            "fetch meta + secrets + dynamic compute + full sort + page-50 hydrate",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                let meta = fetch_plain_rank_meta(conn);
                let mut ids = rank_dynamic_ids(&meta, Some(&secrets), now, None);
                ids.truncate(PAGE_SIZE);
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    // C2 top-50 covering
    {
        let p = fx.work_copy(&fx.dynamic_cov_db, "c2");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        results.push(measure_loop(
            "C2_dynamic_topk50_cov",
            n,
            "locked",
            &p,
            &mut conn,
            warmup_std,
            iters * 2,
            "covering index fetch + dynamic compute + select_nth_unstable_by(50) + hydrate",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                let meta = fetch_plain_rank_meta(conn);
                let ids = rank_dynamic_ids(&meta, None, now, Some(PAGE_SIZE));
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
        let cipher = default_cipher();
        let secrets = load_unlocked_secrets(&conn, &cipher);
        results.push(measure_loop(
            "C2_dynamic_topk50_cov",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters * 2,
            "covering index fetch + secrets + select_nth_unstable_by(50) + hydrate",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                let meta = fetch_plain_rank_meta(conn);
                let ids = rank_dynamic_ids(&meta, Some(&secrets), now, Some(PAGE_SIZE));
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    // C3 memcache + C4 cached IDs + cold conn + vault unlock
    {
        let p = fx.work_copy(&fx.dynamic_cov_db, "c3c4");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        let cipher = default_cipher();
        let secrets = load_unlocked_secrets(&conn, &cipher);
        let plain_meta = fetch_plain_rank_meta(&conn);
        let full_meta = build_memcache(&plain_meta, Some(&secrets));
        let factored_meta: Vec<FactoredRankMeta> = full_meta
            .iter()
            .map(|m| FactoredRankMeta::from_meta(m, BASE_NOW_MS))
            .collect();

        results.push(measure_loop(
            "C3a_memcache_full_sort",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters * 3,
            "RAM meta cache + dynamic compute + full sort + page-50 hydrate",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                let mut ids = rank_dynamic_indices(&full_meta, now, None);
                ids.truncate(PAGE_SIZE);
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));
        results.push(measure_loop(
            "C3a_memcache_topk50",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters * 3,
            "RAM meta cache + dynamic compute + top-50 select + page-50 hydrate",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                let ids = rank_dynamic_indices(&full_meta, now, Some(PAGE_SIZE));
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));
        results.push(measure_loop(
            "C3b_memcache_factored_topk50",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters * 3,
            "RAM meta cache + precomputed ln1p/exp + top-50 select + page-50 hydrate",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                let ids = rank_dynamic_factored(&factored_meta, BASE_NOW_MS, now, Some(PAGE_SIZE));
                fetch_page_cards(conn, &ids, Some(&secrets)).len()
            },
        ));
        results.push(measure_loop(
            "C3_pure_cpu_full_sort_no_db",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters * 4,
            "PURE compute + full sort in RAM (no SQLite)",
            |_, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                rank_dynamic_indices(&full_meta, now, None).len()
            },
        ));
        results.push(measure_loop(
            "C3_pure_cpu_topk50_no_db",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters * 4,
            "PURE compute + top-50 in RAM (no SQLite)",
            |_, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                rank_dynamic_indices(&full_meta, now, Some(PAGE_SIZE)).len()
            },
        ));
        results.push(measure_loop(
            "C3b_pure_cpu_factored_topk50",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters * 4,
            "PURE factored compute + top-50 in RAM (no SQLite)",
            |_, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                rank_dynamic_factored(&factored_meta, BASE_NOW_MS, now, Some(PAGE_SIZE)).len()
            },
        ));
        for k in [20usize, 100, 500] {
            results.push(measure_loop(
                &format!("C3_pure_cpu_topk{k}"),
                n,
                "unlocked",
                &p,
                &mut conn,
                warmup_std,
                iters * 4,
                "PURE compute + top-K in RAM (no SQLite)",
                |_, i| {
                    let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                    rank_dynamic_indices(&full_meta, now, Some(k)).len()
                },
            ));
        }

        let cached_ids = rank_dynamic_indices(&full_meta, BASE_NOW_MS, None);
        results.push(measure_loop(
            "C4_cached_ids_page1_hydrate",
            n,
            "unlocked",
            &p,
            &mut conn,
            warmup_std,
            iters * 4,
            "cached sorted Vec<ID> (zero math, zero sort); hydrate page 1",
            |conn, _| {
                let end = PAGE_SIZE.min(cached_ids.len());
                fetch_page_cards(conn, &cached_ids[..end], Some(&secrets)).len()
            },
        ));

        drop(conn);
        let cold_iters = if n >= 50_000 { 8 } else { 15 };
        for (tag, master, use_c2) in [
            ("C7_cold_conn_C1_full_sort", &fx.dynamic_cov_db, false),
            ("C7_cold_conn_C2_topk50", &fx.dynamic_cov_db, true),
        ] {
            let mut samples = Vec::with_capacity(cold_iters);
            for i in 0..cold_iters {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                let t0 = Instant::now();
                let c = open_db(master, SyncMode::Normal, true);
                let meta = fetch_plain_rank_meta(&c);
                let mut ids = rank_dynamic_ids(
                    &meta,
                    None,
                    now,
                    if use_c2 { Some(PAGE_SIZE) } else { None },
                );
                ids.truncate(PAGE_SIZE);
                black_box(fetch_page_cards(&c, &ids, None).len());
                drop(c);
                samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
            }
            let sz = FileSizes::capture(master);
            results.push(ScenarioResult {
                scenario: tag.to_string(),
                active_items: n,
                vault_state: "locked".to_string(),
                timing: TimingStats::from_samples_us(samples),
                per_iter_allocs: 0.0,
                per_iter_alloc_bytes: 0.0,
                peak_rust_live_bytes: 0,
                user_cpu_ms_per_iter: 0.0,
                sys_cpu_ms_per_iter: 0.0,
                max_rss_bytes: ProcessMetrics::capture().max_rss_bytes,
                total_changes_per_iter: 0.0,
                cache_hits_per_iter: 0.0,
                cache_misses_per_iter: 0.0,
                cache_writes_per_iter: 0.0,
                db_bytes_before: sz.db_bytes,
                wal_bytes_peak: sz.wal_bytes,
                db_bytes_after_ckpt: sz.db_bytes,
                sqlite_mem_used_bytes: 0,
                notes: "fresh Connection::open() each iter (cold SQLite cache; OS page cache warm)".to_string(),
            });
        }
        {
            let mut samples = Vec::with_capacity(cold_iters);
            for _ in 0..cold_iters {
                let t0 = Instant::now();
                let c = open_db(&fx.persisted_idx_db, SyncMode::Normal, true);
                let ids = query_persisted_page(&c, PAGE_SIZE, 0, None);
                black_box(fetch_page_cards(&c, &ids, None).len());
                drop(c);
                samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
            }
            let sz = FileSizes::capture(&fx.persisted_idx_db);
            results.push(ScenarioResult {
                scenario: "C7_cold_conn_B1_idx".to_string(),
                active_items: n,
                vault_state: "locked".to_string(),
                timing: TimingStats::from_samples_us(samples),
                per_iter_allocs: 0.0,
                per_iter_alloc_bytes: 0.0,
                peak_rust_live_bytes: 0,
                user_cpu_ms_per_iter: 0.0,
                sys_cpu_ms_per_iter: 0.0,
                max_rss_bytes: ProcessMetrics::capture().max_rss_bytes,
                total_changes_per_iter: 0.0,
                cache_hits_per_iter: 0.0,
                cache_misses_per_iter: 0.0,
                cache_writes_per_iter: 0.0,
                db_bytes_before: sz.db_bytes,
                wal_bytes_peak: sz.wal_bytes,
                db_bytes_after_ckpt: sz.db_bytes,
                sqlite_mem_used_bytes: 0,
                notes: "fresh Connection::open() each iter (cold SQLite cache; stale score)".to_string(),
            });
        }

        // One-time vault unlock (decrypt all 20% secrets)
        {
            let p2 = fx.work_copy(&fx.dynamic_cov_db, "unlock");
            let mut c2 = open_db(&p2, SyncMode::Normal, true);
            let cipher2 = default_cipher();
            results.push(measure_loop(
                "Vault_unlock_decrypt_all_secrets",
                n,
                "unlocked",
                &p2,
                &mut c2,
                1,
                if n >= 50_000 { 6 } else { 15 },
                "one-time unlock: read & XChaCha20-Poly1305 decrypt all 20% secret rows (excl. Argon2id)",
                |c2, _| load_unlocked_secrets(c2, &cipher2).len(),
            ));
            drop(c2);
            let _ = std::fs::remove_file(&p2);
        }

        let _ = std::fs::remove_file(&p);
    }

    // Exact ordering parity check
    if n > 0 {
        let p = fx.work_copy(&fx.dynamic_cov_db, "parity");
        let conn = open_db(&p, SyncMode::Normal, true);
        let cipher = default_cipher();
        let secrets = load_unlocked_secrets(&conn, &cipher);
        let plain = fetch_plain_rank_meta(&conn);
        let full_meta = build_memcache(&plain, Some(&secrets));
        let factored: Vec<FactoredRankMeta> = full_meta
            .iter()
            .map(|m| FactoredRankMeta::from_meta(m, BASE_NOW_MS))
            .collect();
        let now = BASE_NOW_MS + 3 * DAY_MS + 12345;
        let mut c1 = rank_dynamic_ids(&plain, Some(&secrets), now, None);
        c1.truncate(PAGE_SIZE);
        let c2 = rank_dynamic_ids(&plain, Some(&secrets), now, Some(PAGE_SIZE));
        let c3 = rank_dynamic_indices(&full_meta, now, Some(PAGE_SIZE));
        let c3b = rank_dynamic_factored(&factored, BASE_NOW_MS, now, Some(PAGE_SIZE));
        assert_eq!(c1, c2, "C1 vs C2 mismatch at n={n}");
        assert_eq!(c1, c3, "C1 vs C3 mismatch at n={n}");
        assert_eq!(c1, c3b, "C1 vs C3b mismatch at n={n}");
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    results
}

/// Realistic outlier-body suite: 2% of notes carry ~100 KiB bodies (SQLite overflow pages).
pub fn run_outlier_suite(work_dir: &Path, active_count: usize) -> Vec<ScenarioResult> {
    let items = generate_dataset(active_count, 0x0E71_1E20 ^ active_count as u64, true);
    let mut out = Vec::new();
    let mk = |name: &str, schema: SchemaMode| {
        let p = work_dir.join(format!("outlier_{active_count}_{name}.sqlite"));
        let mut cipher = default_cipher();
        let cfg = DbConfig {
            schema,
            sync: SyncMode::Normal,
            secure_delete: true,
            with_fts_and_tags: false,
        };
        let conn = create_and_seed_db(&p, &items, &cfg, &mut cipher, BASE_NOW_MS);
        drop(conn);
        p
    };
    let p_persisted = mk("persisted_idx", SchemaMode::PersistedIndexed);
    let p_p_noidx = mk("persisted_noidx", SchemaMode::PersistedUnindexed);
    let p_dyn_cov = mk("dyn_cov", SchemaMode::DynamicCovering);
    let p_dyn_plain = mk("dyn_plain", SchemaMode::DynamicPlain);

    let iters = 15usize;
    {
        let mut conn = open_db(&p_persisted, SyncMode::Normal, true);
        out.push(measure_loop(
            "Outlier_A2c_batched_idx_locked",
            active_count,
            "locked",
            &p_persisted,
            &mut conn,
            1,
            iters.min(8),
            "2% 100KB overflow notes; plain-only batched UPDATE",
            |conn, i| {
                refresh_persisted_scores_batched(conn, BASE_NOW_MS + ((i as i64) + 1) * 1000, false, None, None);
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, None);
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
        out.push(measure_loop(
            "Outlier_B1_idx_locked",
            active_count,
            "locked",
            &p_persisted,
            &mut conn,
            2,
            iters * 2,
            "2% 100KB overflow notes; B1 indexed read (stale)",
            |conn, _| {
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, None);
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
        drop(conn);
    }
    {
        let mut conn = open_db(&p_p_noidx, SyncMode::Normal, true);
        out.push(measure_loop(
            "Outlier_B2_noidx_locked",
            active_count,
            "locked",
            &p_p_noidx,
            &mut conn,
            2,
            iters,
            "2% 100KB overflow notes; B2 no index (stale)",
            |conn, _| {
                let ids = query_persisted_page(conn, PAGE_SIZE, 0, None);
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
        drop(conn);
    }
    {
        let mut conn = open_db(&p_dyn_plain, SyncMode::Normal, true);
        out.push(measure_loop(
            "Outlier_B5_udf_locked",
            active_count,
            "locked",
            &p_dyn_plain,
            &mut conn,
            2,
            iters,
            "2% 100KB overflow notes; SQLite scalar UDF ORDER BY",
            |conn, i| {
                let ids = query_sql_udf_page(conn, BASE_NOW_MS + ((i as i64) + 1) * 1000, PAGE_SIZE, 0, None);
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
        out.push(measure_loop(
            "Outlier_C1_plain_locked",
            active_count,
            "locked",
            &p_dyn_plain,
            &mut conn,
            2,
            iters,
            "2% 100KB overflow notes; table scan meta fetch + full sort",
            |conn, i| {
                let meta = fetch_plain_rank_meta(conn);
                let mut ids = rank_dynamic_ids(&meta, None, BASE_NOW_MS + ((i as i64) + 1) * 1000, None);
                ids.truncate(PAGE_SIZE);
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
        drop(conn);
    }
    {
        let mut conn = open_db(&p_dyn_cov, SyncMode::Normal, true);
        out.push(measure_loop(
            "Outlier_A5_eager_body_locked",
            active_count,
            "locked",
            &p_dyn_cov,
            &mut conn,
            1,
            iters.min(8),
            "2% 100KB overflow notes; eager full-body SELECT + sort",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                let mut stmt = conn
                    .prepare_cached("SELECT id, pinned, usage_count, updated_at, body FROM items WHERE deleted_at IS NULL AND kind IN (0, 1)")
                    .unwrap();
                let mut rows: Vec<(String, bool, f64, i64, usize)> = stmt
                    .query_map([], |r| {
                        let id: String = r.get(0)?;
                        let pinned = r.get::<_, i64>(1)? != 0;
                        let usage: i64 = r.get(2)?;
                        let upd: i64 = r.get(3)?;
                        let blen: usize = r.get::<_, String>(4)?.len();
                        Ok((id, pinned, frequency_score(usage as u64, upd, now), upd, blen))
                    })
                    .unwrap()
                    .map(|r| r.unwrap())
                    .collect();
                rows.sort_unstable_by(|a, b| cmp_order(a.1, a.2, a.3, &a.0, b.1, b.2, b.3, &b.0));
                rows.truncate(PAGE_SIZE);
                black_box(rows.iter().map(|r| r.4).sum::<usize>())
            },
        ));
        out.push(measure_loop(
            "Outlier_C1_cov_locked",
            active_count,
            "locked",
            &p_dyn_cov,
            &mut conn,
            2,
            iters * 2,
            "2% 100KB overflow notes; covering index (never touches overflow pages!)",
            |conn, i| {
                let meta = fetch_plain_rank_meta(conn);
                let mut ids = rank_dynamic_ids(&meta, None, BASE_NOW_MS + ((i as i64) + 1) * 1000, None);
                ids.truncate(PAGE_SIZE);
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
        out.push(measure_loop(
            "Outlier_C2_topk50_cov_locked",
            active_count,
            "locked",
            &p_dyn_cov,
            &mut conn,
            2,
            iters * 2,
            "2% 100KB overflow notes; covering index + top-50 select",
            |conn, i| {
                let meta = fetch_plain_rank_meta(conn);
                let ids = rank_dynamic_ids(&meta, None, BASE_NOW_MS + ((i as i64) + 1) * 1000, Some(PAGE_SIZE));
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
        drop(conn);
    }

    for p in [p_persisted, p_p_noidx, p_dyn_cov, p_dyn_plain] {
        let _ = std::fs::remove_file(&p);
        let b = p.to_string_lossy();
        let _ = std::fs::remove_file(format!("{b}-wal"));
        let _ = std::fs::remove_file(format!("{b}-shm"));
    }
    out
}

/// Realistic normalized tag-filter + FTS5 search-then-rank suite (`N = 10,000`).
pub fn run_filter_fts_suite(work_dir: &Path, active_count: usize) -> Vec<ScenarioResult> {
    let items = generate_dataset(active_count, 0xF755_7A65 ^ active_count as u64, false);
    let p_pers = work_dir.join(format!("fts_{active_count}_pers.sqlite"));
    let p_dyn = work_dir.join(format!("fts_{active_count}_dyn.sqlite"));
    let mut c1 = default_cipher();
    let conn_p = create_and_seed_db(
        &p_pers,
        &items,
        &DbConfig {
            schema: SchemaMode::PersistedIndexed,
            sync: SyncMode::Normal,
            secure_delete: true,
            with_fts_and_tags: true,
        },
        &mut c1,
        BASE_NOW_MS,
    );
    let has_fts = sqlite_has_fts5(&conn_p);
    drop(conn_p);
    let mut c2 = default_cipher();
    let conn_d = create_and_seed_db(
        &p_dyn,
        &items,
        &DbConfig {
            schema: SchemaMode::DynamicCovering,
            sync: SyncMode::Normal,
            secure_delete: true,
            with_fts_and_tags: true,
        },
        &mut c2,
        BASE_NOW_MS,
    );
    drop(conn_d);

    let mut out = Vec::new();
    let mut cp = open_db(&p_pers, SyncMode::Normal, true);
    let mut cd = open_db(&p_dyn, SyncMode::Normal, true);

    // Single tag filter (~12% of plain items match)
    out.push(measure_loop(
        "Filter_Tag_B1_persisted_idx",
        active_count,
        "locked",
        &p_pers,
        &mut cp,
        3,
        30,
        "normalized tags+item_tags join; B1 ORDER BY persisted frequency_score (stale)",
        |conn, _| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT i.id FROM items i
                     JOIN item_tags it ON it.item_id = i.id
                     JOIN tags t ON t.tag_id = it.tag_id
                     WHERE t.name = 'rust' AND i.deleted_at IS NULL
                     ORDER BY i.frequency_score DESC, i.updated_at DESC, i.id ASC
                     LIMIT 50",
                )
                .unwrap();
            let ids: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
            fetch_page_cards(conn, &ids, None).len()
        },
    ));
    out.push(measure_loop(
        "Filter_Tag_C2_dynamic_topk50",
        active_count,
        "locked",
        &p_dyn,
        &mut cd,
        3,
        30,
        "normalized tags+item_tags join; C2 dynamic compute + top-50 (exact)",
        |conn, i| {
            let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
            let mut stmt = conn
                .prepare_cached(
                    "SELECT i.id, i.pinned, i.usage_count, i.updated_at
                     FROM items i
                     JOIN item_tags it ON it.item_id = i.id
                     JOIN tags t ON t.tag_id = it.tag_id
                     WHERE t.name = 'rust' AND i.deleted_at IS NULL",
                )
                .unwrap();
            let meta: Vec<RankMeta> = stmt
                .query_map([], |r| {
                    Ok(RankMeta {
                        id: r.get(0)?,
                        pinned: r.get::<_, i64>(1)? != 0,
                        usage_count: r.get::<_, i64>(2)? as u64,
                        updated_at_ms: r.get(3)?,
                    })
                })
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            let ids = rank_dynamic_ids(&meta, None, now, Some(PAGE_SIZE));
            fetch_page_cards(conn, &ids, None).len()
        },
    ));

    if has_fts {
        out.push(measure_loop(
            "Filter_FTS5_prefix_C2_dynamic",
            active_count,
            "locked",
            &p_dyn,
            &mut cd,
            3,
            30,
            "FTS5 prefix MATCH 'auth*' + dynamic frequency top-50 (exact)",
            |conn, i| {
                let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT i.id, i.pinned, i.usage_count, i.updated_at
                         FROM items_fts f
                         JOIN items i ON i.id = f.item_id
                         WHERE items_fts MATCH 'auth*' AND i.deleted_at IS NULL",
                    )
                    .unwrap();
                let meta: Vec<RankMeta> = stmt
                    .query_map([], |r| {
                        Ok(RankMeta {
                            id: r.get(0)?,
                            pinned: r.get::<_, i64>(1)? != 0,
                            usage_count: r.get::<_, i64>(2)? as u64,
                            updated_at_ms: r.get(3)?,
                        })
                    })
                    .unwrap()
                    .map(|r| r.unwrap())
                    .collect();
                let ids = rank_dynamic_ids(&meta, None, now, Some(PAGE_SIZE));
                fetch_page_cards(conn, &ids, None).len()
            },
        ));
    }

    drop(cp);
    drop(cd);
    for p in [p_pers, p_dyn] {
        let _ = std::fs::remove_file(&p);
        let b = p.to_string_lossy();
        let _ = std::fs::remove_file(format!("{b}-wal"));
        let _ = std::fs::remove_file(format!("{b}-shm"));
    }
    out
}

pub fn check_pair_flip_and_math_parity(items: &[SyntheticItem]) -> PairFlipCheck {
    let t0 = BASE_NOW_MS;
    let t7 = BASE_NOW_MS + 7 * DAY_MS;
    let t0_a = frequency_score(0, t0, t0);
    let t0_b = frequency_score(1, t0 - 14 * DAY_MS, t0);
    let t7_a = frequency_score(0, t0, t7);
    let t7_b = frequency_score(1, t0 - 14 * DAY_MS, t7);

    let mut max_diff = 0.0f64;
    for item in items {
        if item.deleted_at_ms.is_some() {
            continue;
        }
        let usage = item
            .secret_payload
            .as_ref()
            .map_or(item.usage_count, |p| p.usage_count);
        let m = RankMeta {
            id: item.id.clone(),
            pinned: item.pinned,
            usage_count: usage,
            updated_at_ms: item.updated_at_ms,
        };
        let fm = FactoredRankMeta::from_meta(&m, BASE_NOW_MS);
        for &now in &[t0, t0 + HOUR_MS, t7, t0 + 90 * DAY_MS] {
            let exact = frequency_score(usage, item.updated_at_ms, now);
            let nf = (-DECAY_K * ((now - BASE_NOW_MS) as f64)).exp();
            let fact = frequency_score_factored(
                fm.log1p_usage,
                fm.base_recency,
                fm.updated_at_ms,
                now,
                nf,
            );
            let diff = (exact - fact).abs();
            if diff > max_diff {
                max_diff = diff;
            }
        }
    }

    PairFlipCheck {
        t0_a_score: t0_a,
        t0_b_score: t0_b,
        t0_order: if t0_a > t0_b { "A, B" } else { "B, A" }.to_string(),
        t7_a_score: t7_a,
        t7_b_score: t7_b,
        t7_order: if t7_a > t7_b { "A, B" } else { "B, A" }.to_string(),
        factored_max_abs_diff: max_diff,
    }
}

fn count_inversions(arr: &mut [usize], buf: &mut [usize]) -> u64 {
    let n = arr.len();
    if n <= 1 {
        return 0;
    }
    let mid = n / 2;
    let mut inv = count_inversions(&mut arr[..mid], &mut buf[..mid]);
    inv += count_inversions(&mut arr[mid..], &mut buf[mid..]);
    let (mut i, mut j, mut k) = (0, mid, 0);
    while i < mid && j < n {
        if arr[i] <= arr[j] {
            buf[k] = arr[i];
            i += 1;
        } else {
            buf[k] = arr[j];
            inv += (mid - i) as u64;
            j += 1;
        }
        k += 1;
    }
    while i < mid {
        buf[k] = arr[i];
        i += 1;
        k += 1;
    }
    while j < n {
        buf[k] = arr[j];
        j += 1;
        k += 1;
    }
    arr.copy_from_slice(&buf[..n]);
    inv
}

pub fn run_drift_audit(fx: &FixtureSet) -> Vec<DriftRow> {
    let n = fx.active_count;
    if n == 0 {
        return Vec::new();
    }
    let base_meta: Vec<RankMeta> = fx
        .items
        .iter()
        .filter(|it| it.deleted_at_ms.is_none())
        .map(|it| RankMeta {
            id: it.id.clone(),
            pinned: it.pinned,
            usage_count: it
                .secret_payload
                .as_ref()
                .map_or(it.usage_count, |p| p.usage_count),
            updated_at_ms: it.updated_at_ms,
        })
        .collect();

    let drifts: &[(&str, i64)] = &[
        ("+1h", HOUR_MS),
        ("+6h", 6 * HOUR_MS),
        ("+1d", DAY_MS),
        ("+3d", 3 * DAY_MS),
        ("+7d (1 half-life)", 7 * DAY_MS),
        ("+14d (2 half-lives)", 14 * DAY_MS),
        ("+30d", 30 * DAY_MS),
        ("+90d", 90 * DAY_MS),
    ];

    let mut rows = Vec::new();
    for &mut_pct in &[0.0f64, 5.0] {
        for &(label, dt) in drifts {
            let mut rng = Rng::new(0xBEEF_0001 ^ (dt as u64));
            let now = BASE_NOW_MS + dt;
            let mut stale_scores: Vec<(usize, bool, f64, i64)> =
                Vec::with_capacity(base_meta.len());
            let mut true_scores: Vec<(usize, bool, f64, i64)> =
                Vec::with_capacity(base_meta.len());

            for (i, m) in base_meta.iter().enumerate() {
                let is_mut = mut_pct > 0.0 && (rng.gen_range(1000) as f64) < mut_pct * 10.0;
                let (u, t_upd, stale_score) = if is_mut {
                    let edit_t = BASE_NOW_MS + (rng.gen_range(dt.max(1) as u64) as i64);
                    let new_u = m.usage_count + 1;
                    (new_u, edit_t, frequency_score(new_u, edit_t, edit_t))
                } else {
                    (
                        m.usage_count,
                        m.updated_at_ms,
                        frequency_score(m.usage_count, m.updated_at_ms, BASE_NOW_MS),
                    )
                };
                stale_scores.push((i, m.pinned, stale_score, t_upd));
                true_scores.push((i, m.pinned, frequency_score(u, t_upd, now), t_upd));
            }

            let cmp = |a: &(usize, bool, f64, i64), b: &(usize, bool, f64, i64)| {
                b.1.cmp(&a.1)
                    .then_with(|| b.2.total_cmp(&a.2))
                    .then_with(|| b.3.cmp(&a.3))
                    .then_with(|| base_meta[a.0].id.cmp(&base_meta[b.0].id))
            };
            stale_scores.sort_unstable_by(cmp);
            true_scores.sort_unstable_by(cmp);

            let m = base_meta.len();
            let mut true_pos = vec![0usize; m];
            for (rank, x) in true_scores.iter().enumerate() {
                true_pos[x.0] = rank;
            }

            let check_k = |k: usize| -> (usize, usize) {
                let kk = k.min(m);
                let mut pos_mm = 0usize;
                let true_set: HashSet<usize> = true_scores[..kk].iter().map(|x| x.0).collect();
                let mut displaced = 0usize;
                for r in 0..kk {
                    let id = stale_scores[r].0;
                    if id != true_scores[r].0 {
                        pos_mm += 1;
                    }
                    if !true_set.contains(&id) {
                        displaced += 1;
                    }
                }
                (pos_mm, displaced)
            };

            let (t20p, t20d) = check_k(20);
            let (t50p, t50d) = check_k(50);
            let (t100p, t100d) = check_k(100);

            let mut perm: Vec<usize> = stale_scores.iter().map(|x| true_pos[x.0]).collect();
            let mut buf = vec![0usize; m];
            let mut max_jump = 0usize;
            let mut sum_d2 = 0.0f64;
            for (stale_r, &true_r) in perm.iter().enumerate() {
                let d = stale_r.abs_diff(true_r);
                if d > max_jump {
                    max_jump = d;
                }
                let df = (stale_r as f64) - (true_r as f64);
                sum_d2 += df * df;
            }
            let inversions = count_inversions(&mut perm, &mut buf);
            let total_pairs = (m as f64) * ((m as f64) - 1.0) / 2.0;
            let inv_pct = if total_pairs > 0.0 {
                (inversions as f64) * 100.0 / total_pairs
            } else {
                0.0
            };
            let spearman = if m > 1 {
                1.0 - (6.0 * sum_d2) / ((m as f64) * ((m as f64) * (m as f64) - 1.0))
            } else {
                1.0
            };

            rows.push(DriftRow {
                active_items: n,
                drift_label: label.to_string(),
                drift_ms: dt,
                mutation_pct: mut_pct,
                top20_pos_mismatch: t20p,
                top20_set_displaced: t20d,
                top50_pos_mismatch: t50p,
                top50_set_displaced: t50d,
                top100_pos_mismatch: t100p,
                top100_set_displaced: t100d,
                full_inversions: inversions,
                inversion_pct: inv_pct,
                spearman_rho: spearman,
                max_rank_jump: max_jump,
            });
        }
    }
    rows
}

pub fn capture_query_plans(fx: &FixtureSet) -> Vec<QueryPlanEntry> {
    let mut plans = Vec::new();
    let conn_p = open_db(&fx.persisted_idx_db, SyncMode::Normal, true);
    for (label, sql) in [
        ("A_refresh_select", "SELECT id, usage_count, updated_at, frequency_score FROM items WHERE deleted_at IS NULL AND kind IN (0, 1)"),
        ("A_refresh_update", "UPDATE items SET frequency_score = 1.23 WHERE id = 'x'"),
        ("B1_indexed_order_by", "SELECT id FROM items WHERE deleted_at IS NULL AND kind IN (0, 1) ORDER BY pinned DESC, frequency_score DESC, updated_at DESC, id ASC LIMIT 50"),
        ("Page_hydration_in", "SELECT id, kind, title, description, tags, substr(body, 1, 180), language, pinned, usage_count, updated_at FROM items WHERE id IN ('a','b','c')"),
    ] {
        plans.push(QueryPlanEntry {
            label: label.to_string(),
            sql: sql.to_string(),
            plan: explain_query_plan(&conn_p, sql),
        });
    }
    drop(conn_p);

    let conn_pn = open_db(&fx.persisted_noidx_db, SyncMode::Normal, true);
    let sql_b2 = "SELECT id FROM items WHERE deleted_at IS NULL AND kind IN (0, 1) ORDER BY pinned DESC, frequency_score DESC, updated_at DESC, id ASC LIMIT 50";
    plans.push(QueryPlanEntry {
        label: "B2_unindexed_order_by".to_string(),
        sql: sql_b2.to_string(),
        plan: explain_query_plan(&conn_pn, sql_b2),
    });
    drop(conn_pn);

    let conn_dc = open_db(&fx.dynamic_cov_db, SyncMode::Normal, true);
    let sql_c1 = "SELECT id, pinned, usage_count, updated_at FROM items WHERE deleted_at IS NULL AND kind IN (0, 1)";
    plans.push(QueryPlanEntry {
        label: "C_covering_index_meta".to_string(),
        sql: sql_c1.to_string(),
        plan: explain_query_plan(&conn_dc, sql_c1),
    });
    drop(conn_dc);

    let conn_dp = open_db(&fx.dynamic_plain_db, SyncMode::Normal, true);
    plans.push(QueryPlanEntry {
        label: "C_plain_index_meta".to_string(),
        sql: sql_c1.to_string(),
        plan: explain_query_plan(&conn_dp, sql_c1),
    });
    let sql_b5 = "SELECT id FROM items WHERE deleted_at IS NULL AND kind IN (0, 1) ORDER BY pinned DESC, freq_score(usage_count, updated_at, 1798156800000) DESC, updated_at DESC, id ASC LIMIT 50";
    plans.push(QueryPlanEntry {
        label: "B5_sqlite_scalar_udf".to_string(),
        sql: sql_b5.to_string(),
        plan: explain_query_plan(&conn_dp, sql_b5),
    });
    drop(conn_dp);
    plans
}

pub fn run_readonly_suite(fx: &FixtureSet) -> Vec<ReadonlyResult> {
    let n = fx.active_count;
    let mut out = Vec::new();
    let conn_p = open_db_readonly(&fx.persisted_idx_db);
    let a_err = conn_p.execute(
        "UPDATE items SET frequency_score = frequency_score + 0.0 WHERE deleted_at IS NULL AND kind IN (0, 1)",
        [],
    );
    out.push(ReadonlyResult {
        strategy: "A_persist_on_read".to_string(),
        active_items: n,
        ok: a_err.is_ok(),
        detail: match a_err {
            Ok(k) => format!("updated {k} rows"),
            Err(e) => format!("FAILED as expected: {e}"),
        },
    });
    let b_ok = query_persisted_page(&conn_p, PAGE_SIZE, 0, None);
    out.push(ReadonlyResult {
        strategy: "B1_mutation_only".to_string(),
        active_items: n,
        ok: true,
        detail: format!("returned {} rows (read-only OK, stale score)", b_ok.len()),
    });
    drop(conn_p);

    let conn_d = open_db_readonly(&fx.dynamic_cov_db);
    let b5_ok = query_sql_udf_page(&conn_d, BASE_NOW_MS + DAY_MS, PAGE_SIZE, 0, None);
    out.push(ReadonlyResult {
        strategy: "B5_sqlite_scalar_udf".to_string(),
        active_items: n,
        ok: true,
        detail: format!("returned {} rows (read-only OK, exact score)", b5_ok.len()),
    });
    let meta = fetch_plain_rank_meta(&conn_d);
    let c_ok = rank_dynamic_ids(&meta, None, BASE_NOW_MS + DAY_MS, Some(PAGE_SIZE));
    out.push(ReadonlyResult {
        strategy: "C2_dynamic_topk50".to_string(),
        active_items: n,
        ok: true,
        detail: format!("returned {} rows (read-only OK, exact score)", c_ok.len()),
    });
    drop(conn_d);
    out
}

pub fn run_mutation_suite(fx: &FixtureSet) -> Vec<MutationResult> {
    let n = fx.active_count;
    if n == 0 {
        return Vec::new();
    }
    let plain_ids: Vec<String> = fx
        .items
        .iter()
        .filter(|it| it.deleted_at_ms.is_none() && it.kind != ItemKind::Secret)
        .map(|it| it.id.clone())
        .collect();
    let secret_ids: Vec<String> = fx
        .items
        .iter()
        .filter(|it| it.deleted_at_ms.is_none() && it.kind == ItemKind::Secret)
        .map(|it| it.id.clone())
        .collect();
    let iters = 100usize.min(plain_ids.len()).max(20);
    let mut out = Vec::new();

    {
        let p = fx.work_copy(&fx.persisted_idx_db, "mut_b1");
        let conn = open_db(&p, SyncMode::Normal, true);
        let mut samples = Vec::with_capacity(iters);
        let sql0 = SqliteDbCounters::capture(&conn, false);
        let a0 = AllocSnapshot::capture();
        for i in 0..iters {
            let id = &plain_ids[i % plain_ids.len()];
            let now = BASE_NOW_MS + (i as i64) * 1000;
            let t0 = Instant::now();
            let (u, upd): (i64, i64) = conn
                .prepare_cached("SELECT usage_count, updated_at FROM items WHERE id = ?1")
                .unwrap()
                .query_row(params![id], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap();
            let nu = (u + 1) as u64;
            let score = frequency_score(nu, upd, now);
            conn.prepare_cached("UPDATE items SET usage_count = ?1, frequency_score = ?2 WHERE id = ?3")
                .unwrap()
                .execute(params![nu as i64, score, id])
                .unwrap();
            samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
        }
        let a1 = AllocSnapshot::capture().delta(a0);
        let sql1 = SqliteDbCounters::capture(&conn, false);
        out.push(MutationResult {
            scenario: "B1_note_copy_update_with_score_idx".to_string(),
            active_items: n,
            timing: TimingStats::from_samples_us(samples),
            total_changes_per_iter: sql1.delta_changes(sql0) as f64 / iters as f64,
            per_iter_alloc_bytes: a1.bytes_allocated as f64 / iters as f64,
            notes: "updates usage_count + frequency_score + B-tree index".to_string(),
        });

        if !secret_ids.is_empty() {
            let mut cipher = default_cipher();
            let mut secrets = load_unlocked_secrets(&conn, &cipher);
            let s_iters = 50usize.min(secret_ids.len());
            let mut s_samples = Vec::with_capacity(s_iters);
            let s_sql0 = SqliteDbCounters::capture(&conn, false);
            let s_a0 = AllocSnapshot::capture();
            for i in 0..s_iters {
                let id = &secret_ids[i % secret_ids.len()];
                let now = BASE_NOW_MS + (i as i64) * 1000;
                let t0 = Instant::now();
                let sec = secrets.get_mut(id).unwrap();
                sec.payload.usage_count += 1;
                sec.payload.frequency_score =
                    Some(frequency_score(sec.payload.usage_count, sec.updated_at_ms, now));
                let (nonce, ct) = cipher.encrypt_secret(id, &sec.payload);
                conn.prepare_cached("UPDATE items SET secret_nonce = ?1, secret_ciphertext = ?2 WHERE id = ?3")
                    .unwrap()
                    .execute(params![&nonce[..], &ct[..], id])
                    .unwrap();
                s_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
            }
            let s_a1 = AllocSnapshot::capture().delta(s_a0);
            let s_sql1 = SqliteDbCounters::capture(&conn, false);
            out.push(MutationResult {
                scenario: "B1_secret_copy_reencrypt_1_row".to_string(),
                active_items: n,
                timing: TimingStats::from_samples_us(s_samples),
                total_changes_per_iter: s_sql1.delta_changes(s_sql0) as f64 / s_iters as f64,
                per_iter_alloc_bytes: s_a1.bytes_allocated as f64 / s_iters as f64,
                notes: "updates 1 secret payload (with score) + XChaCha20-Poly1305 re-encrypt".to_string(),
            });
        }
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    {
        let p = fx.work_copy(&fx.dynamic_cov_db, "mut_c");
        let conn = open_db(&p, SyncMode::Normal, true);
        let mut samples = Vec::with_capacity(iters);
        let sql0 = SqliteDbCounters::capture(&conn, false);
        let a0 = AllocSnapshot::capture();
        for i in 0..iters {
            let id = &plain_ids[i % plain_ids.len()];
            let t0 = Instant::now();
            conn.prepare_cached("UPDATE items SET usage_count = usage_count + 1 WHERE id = ?1")
                .unwrap()
                .execute(params![id])
                .unwrap();
            samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
        }
        let a1 = AllocSnapshot::capture().delta(a0);
        let sql1 = SqliteDbCounters::capture(&conn, false);
        out.push(MutationResult {
            scenario: "C_note_copy_update_no_score_idx".to_string(),
            active_items: n,
            timing: TimingStats::from_samples_us(samples),
            total_changes_per_iter: sql1.delta_changes(sql0) as f64 / iters as f64,
            per_iter_alloc_bytes: a1.bytes_allocated as f64 / iters as f64,
            notes: "updates usage_count only (no score column or index)".to_string(),
        });

        if !secret_ids.is_empty() {
            let mut cipher = default_cipher();
            let mut secrets = load_unlocked_secrets(&conn, &cipher);
            let s_iters = 50usize.min(secret_ids.len());
            let mut s_samples = Vec::with_capacity(s_iters);
            let s_sql0 = SqliteDbCounters::capture(&conn, false);
            let s_a0 = AllocSnapshot::capture();
            for i in 0..s_iters {
                let id = &secret_ids[i % secret_ids.len()];
                let t0 = Instant::now();
                let sec = secrets.get_mut(id).unwrap();
                sec.payload.usage_count += 1;
                let (nonce, ct) = cipher.encrypt_secret(id, &sec.payload);
                conn.prepare_cached("UPDATE items SET secret_nonce = ?1, secret_ciphertext = ?2 WHERE id = ?3")
                    .unwrap()
                    .execute(params![&nonce[..], &ct[..], id])
                    .unwrap();
                s_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
            }
            let s_a1 = AllocSnapshot::capture().delta(s_a0);
            let s_sql1 = SqliteDbCounters::capture(&conn, false);
            out.push(MutationResult {
                scenario: "C_secret_copy_reencrypt_1_row".to_string(),
                active_items: n,
                timing: TimingStats::from_samples_us(s_samples),
                total_changes_per_iter: s_sql1.delta_changes(s_sql0) as f64 / s_iters as f64,
                per_iter_alloc_bytes: s_a1.bytes_allocated as f64 / s_iters as f64,
                notes: "updates 1 secret payload (no score field) + XChaCha20-Poly1305 re-encrypt".to_string(),
            });
        }

        let plain_meta = fetch_plain_rank_meta(&conn);
        let mut sorted: Vec<(usize, bool, f64, i64)> = plain_meta
            .iter()
            .enumerate()
            .map(|(i, m)| (i, m.pinned, frequency_score(m.usage_count, m.updated_at_ms, BASE_NOW_MS), m.updated_at_ms))
            .collect();
        let cmp = |a: &(usize, bool, f64, i64), b: &(usize, bool, f64, i64)| {
            b.1.cmp(&a.1)
                .then_with(|| b.2.total_cmp(&a.2))
                .then_with(|| b.3.cmp(&a.3))
                .then_with(|| plain_meta[a.0].id.cmp(&plain_meta[b.0].id))
        };
        sorted.sort_unstable_by(cmp);
        let mut b_samples = Vec::with_capacity(100);
        for i in 0..100 {
            let target_pos = (i * 97) % sorted.len();
            let t0 = Instant::now();
            let mut elem = sorted.remove(target_pos);
            elem.2 += 0.2;
            let ins = sorted.binary_search_by(|x| cmp(x, &elem)).unwrap_or_else(|e| e);
            sorted.insert(ins, elem);
            b_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
        }
        out.push(MutationResult {
            scenario: "C5b_memcache_remove_binsearch_insert".to_string(),
            active_items: n,
            timing: TimingStats::from_samples_us(b_samples),
            total_changes_per_iter: 0.0,
            per_iter_alloc_bytes: 0.0,
            notes: "RAM remove + binary search + insert 1 moved tuple".to_string(),
        });

        drop(conn);
        let _ = std::fs::remove_file(&p);
    }

    out
}

pub fn run_pagination_suite(fx: &FixtureSet) -> Vec<ScenarioResult> {
    let n = fx.active_count;
    if n < 2_500 {
        return Vec::new();
    }
    let mut results = Vec::new();
    let pages = [0usize, 1, 9, 49];

    {
        let p = fx.work_copy(&fx.persisted_idx_db, "page_b1");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        for &pg in &pages {
            let offset = pg * PAGE_SIZE;
            if offset >= n {
                continue;
            }
            results.push(measure_loop(
                &format!("Page_B1_idx_page{}", pg + 1),
                n,
                "locked",
                &p,
                &mut conn,
                3,
                35,
                &format!("SQL OFFSET {offset} LIMIT {PAGE_SIZE} + hydrate"),
                |conn, _| {
                    let ids = query_persisted_page(conn, PAGE_SIZE, offset, None);
                    fetch_page_cards(conn, &ids, None).len()
                },
            ));
        }
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }
    {
        let p = fx.work_copy(&fx.dynamic_plain_db, "page_b5");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        for &pg in &pages {
            let offset = pg * PAGE_SIZE;
            if offset >= n {
                continue;
            }
            results.push(measure_loop(
                &format!("Page_B5_udf_page{}", pg + 1),
                n,
                "locked",
                &p,
                &mut conn,
                2,
                20,
                &format!("SQL scalar UDF OFFSET {offset} LIMIT {PAGE_SIZE} + hydrate"),
                |conn, i| {
                    let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
                    let ids = query_sql_udf_page(conn, now, PAGE_SIZE, offset, None);
                    fetch_page_cards(conn, &ids, None).len()
                },
            ));
        }
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }
    {
        let p = fx.work_copy(&fx.dynamic_cov_db, "page_c4");
        let mut conn = open_db(&p, SyncMode::Normal, true);
        let cipher = default_cipher();
        let secrets = load_unlocked_secrets(&conn, &cipher);
        let plain = fetch_plain_rank_meta(&conn);
        let cached_ids = rank_dynamic_ids(&plain, Some(&secrets), BASE_NOW_MS, None);
        for &pg in &pages {
            let offset = pg * PAGE_SIZE;
            if offset >= cached_ids.len() {
                continue;
            }
            let end = (offset + PAGE_SIZE).min(cached_ids.len());
            results.push(measure_loop(
                &format!("Page_C4_cached_ids_page{}", pg + 1),
                n,
                "unlocked",
                &p,
                &mut conn,
                3,
                35,
                &format!("slice cached_ids[{offset}..{end}] + hydrate"),
                |conn, _| fetch_page_cards(conn, &cached_ids[offset..end], Some(&secrets)).len(),
            ));
        }
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }
    results
}

pub fn run_session_100(fx: &FixtureSet) -> Vec<SessionResult> {
    let n = fx.active_count;
    if n == 0 {
        return Vec::new();
    }

    #[derive(Clone, Copy)]
    enum Turn {
        HomeLoad,
        Paginate(usize),
        Copy(usize),
        Edit(usize),
        ClockAdvance(i64),
    }

    let mut rng = Rng::new(0x5E55_1000 ^ n as u64);
    let mut turns = Vec::with_capacity(100);
    for _ in 0..25 {
        turns.push(Turn::HomeLoad);
    }
    for i in 0..45 {
        turns.push(Turn::Paginate((i % 10) * PAGE_SIZE));
    }
    for i in 0..15 {
        turns.push(Turn::Copy(i));
    }
    for i in 0..10 {
        turns.push(Turn::Edit(i));
    }
    for _ in 0..5 {
        turns.push(Turn::ClockAdvance(6 * HOUR_MS));
    }
    for i in (1..turns.len()).rev() {
        let j = rng.gen_range((i + 1) as u64) as usize;
        turns.swap(i, j);
    }

    let plain_ids: Vec<String> = fx
        .items
        .iter()
        .filter(|it| it.deleted_at_ms.is_none() && it.kind != ItemKind::Secret)
        .map(|it| it.id.clone())
        .collect();

    let mut results = Vec::new();
    let strategies: &[(&str, &Path)] = &[
        ("A2a_batched_reenc_every_read", &fx.persisted_idx_db),
        ("A2c_split_plain_every_read", &fx.persisted_idx_db),
        ("B1_mutation_only_stale", &fx.persisted_idx_db),
        ("B4_periodic_refresh_24h", &fx.persisted_idx_db),
        ("B5_sqlite_scalar_udf", &fx.dynamic_plain_db),
        ("C1_dynamic_full_sort", &fx.dynamic_cov_db),
        ("C2_dynamic_topk50", &fx.dynamic_cov_db),
        ("C3_C4_memcache_lazy_dirty", &fx.dynamic_cov_db),
    ];

    for &(name, master) in strategies {
        let p = fx.work_copy(master, &format!("sess_{name}"));
        let mut conn = open_db(&p, SyncMode::Normal, true);
        let mut cipher = default_cipher();
        let mut secrets = load_unlocked_secrets(&conn, &cipher);

        wal_checkpoint_truncate(&conn);
        let sz_start = FileSizes::capture(&p);
        let sql_start = SqliteDbCounters::capture(&conn, true);
        AllocSnapshot::reset_peak();
        let alloc_start = AllocSnapshot::capture();
        let pm_start = ProcessMetrics::capture();

        let mut now_ms = BASE_NOW_MS;
        let mut last_refresh_ms = BASE_NOW_MS;
        let mut wal_peak = sz_start.wal_bytes;
        let mut read_samples = Vec::new();
        let mut write_samples = Vec::new();

        let plain_cache = fetch_plain_rank_meta(&conn);
        let mut full_cache = build_memcache(&plain_cache, Some(&secrets));
        let id_to_idx: HashMap<String, usize> = full_cache
            .iter()
            .enumerate()
            .map(|(i, m)| (m.id.clone(), i))
            .collect();
        let mut cached_order: Vec<String> = rank_dynamic_indices(&full_cache, now_ms, None);
        let mut dirty = false;

        let t_all = Instant::now();
        for turn in &turns {
            match *turn {
                Turn::ClockAdvance(dt) => {
                    now_ms += dt;
                    dirty = true;
                }
                Turn::HomeLoad => {
                    let t0 = Instant::now();
                    let count = match name {
                        "A2a_batched_reenc_every_read" => {
                            refresh_persisted_scores_batched(&mut conn, now_ms, false, Some(&mut secrets), Some(&mut cipher));
                            let ids = query_persisted_page(&conn, PAGE_SIZE, 0, Some(&secrets));
                            fetch_page_cards(&conn, &ids, Some(&secrets)).len()
                        }
                        "A2c_split_plain_every_read" => {
                            refresh_persisted_scores_batched(&mut conn, now_ms, false, None, None);
                            for sec in secrets.values_mut() {
                                sec.payload.frequency_score =
                                    Some(frequency_score(sec.payload.usage_count, sec.updated_at_ms, now_ms));
                            }
                            let ids = query_persisted_page(&conn, PAGE_SIZE, 0, Some(&secrets));
                            fetch_page_cards(&conn, &ids, Some(&secrets)).len()
                        }
                        "B1_mutation_only_stale" => {
                            let ids = query_persisted_page(&conn, PAGE_SIZE, 0, Some(&secrets));
                            fetch_page_cards(&conn, &ids, Some(&secrets)).len()
                        }
                        "B4_periodic_refresh_24h" => {
                            if now_ms - last_refresh_ms >= DAY_MS {
                                refresh_persisted_scores_batched(&mut conn, now_ms, false, Some(&mut secrets), Some(&mut cipher));
                                last_refresh_ms = now_ms;
                            }
                            let ids = query_persisted_page(&conn, PAGE_SIZE, 0, Some(&secrets));
                            fetch_page_cards(&conn, &ids, Some(&secrets)).len()
                        }
                        "B5_sqlite_scalar_udf" => {
                            let ids = query_sql_udf_page(&conn, now_ms, PAGE_SIZE, 0, Some(&secrets));
                            fetch_page_cards(&conn, &ids, Some(&secrets)).len()
                        }
                        "C1_dynamic_full_sort" => {
                            let meta = fetch_plain_rank_meta(&conn);
                            let mut ids = rank_dynamic_ids(&meta, Some(&secrets), now_ms, None);
                            ids.truncate(PAGE_SIZE);
                            fetch_page_cards(&conn, &ids, Some(&secrets)).len()
                        }
                        "C2_dynamic_topk50" => {
                            let meta = fetch_plain_rank_meta(&conn);
                            let ids = rank_dynamic_ids(&meta, Some(&secrets), now_ms, Some(PAGE_SIZE));
                            fetch_page_cards(&conn, &ids, Some(&secrets)).len()
                        }
                        "C3_C4_memcache_lazy_dirty" => {
                            if dirty {
                                cached_order = rank_dynamic_indices(&full_cache, now_ms, None);
                                dirty = false;
                            }
                            let end = PAGE_SIZE.min(cached_order.len());
                            fetch_page_cards(&conn, &cached_order[..end], Some(&secrets)).len()
                        }
                        _ => unreachable!(),
                    };
                    black_box(count);
                    read_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                }
                Turn::Paginate(offset) => {
                    let t0 = Instant::now();
                    let off = offset.min(n.saturating_sub(PAGE_SIZE));
                    let count = match name {
                        "A2a_batched_reenc_every_read"
                        | "A2c_split_plain_every_read"
                        | "B1_mutation_only_stale"
                        | "B4_periodic_refresh_24h" => {
                            let ids = query_persisted_page(&conn, PAGE_SIZE, off, Some(&secrets));
                            fetch_page_cards(&conn, &ids, Some(&secrets)).len()
                        }
                        "B5_sqlite_scalar_udf" => {
                            // Proper OFFSET pagination for B5 (fixed from earlier run)
                            let ids = query_sql_udf_page(&conn, now_ms, PAGE_SIZE, off, Some(&secrets));
                            fetch_page_cards(&conn, &ids, Some(&secrets)).len()
                        }
                        "C1_dynamic_full_sort" => {
                            let meta = fetch_plain_rank_meta(&conn);
                            let ids = rank_dynamic_ids(&meta, Some(&secrets), now_ms, None);
                            let end = (off + PAGE_SIZE).min(ids.len());
                            fetch_page_cards(&conn, if off < end { &ids[off..end] } else { &[] }, Some(&secrets)).len()
                        }
                        "C2_dynamic_topk50" => {
                            let meta = fetch_plain_rank_meta(&conn);
                            let ids = rank_dynamic_ids(&meta, Some(&secrets), now_ms, Some(off + PAGE_SIZE));
                            let end = (off + PAGE_SIZE).min(ids.len());
                            fetch_page_cards(&conn, if off < end { &ids[off..end] } else { &[] }, Some(&secrets)).len()
                        }
                        "C3_C4_memcache_lazy_dirty" => {
                            let end = (off + PAGE_SIZE).min(cached_order.len());
                            fetch_page_cards(&conn, if off < end { &cached_order[off..end] } else { &[] }, Some(&secrets)).len()
                        }
                        _ => unreachable!(),
                    };
                    black_box(count);
                    read_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                }
                Turn::Copy(idx) => {
                    let id = &plain_ids[idx % plain_ids.len()];
                    let t0 = Instant::now();
                    if name.starts_with('A') || name.starts_with("B1") || name.starts_with("B4") {
                        let (u, upd): (i64, i64) = conn
                            .prepare_cached("SELECT usage_count, updated_at FROM items WHERE id = ?1")
                            .unwrap()
                            .query_row(params![id], |r| Ok((r.get(0)?, r.get(1)?)))
                            .unwrap();
                        let nu = (u + 1) as u64;
                        let s = frequency_score(nu, upd, now_ms);
                        conn.prepare_cached("UPDATE items SET usage_count = ?1, frequency_score = ?2 WHERE id = ?3")
                            .unwrap()
                            .execute(params![nu as i64, s, id])
                            .unwrap();
                    } else {
                        conn.prepare_cached("UPDATE items SET usage_count = usage_count + 1 WHERE id = ?1")
                            .unwrap()
                            .execute(params![id])
                            .unwrap();
                        if name == "C3_C4_memcache_lazy_dirty" {
                            if let Some(&ci) = id_to_idx.get(id) {
                                full_cache[ci].usage_count += 1;
                                dirty = true;
                            }
                        }
                    }
                    write_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                }
                Turn::Edit(idx) => {
                    let id = &plain_ids[(idx * 7 + 3) % plain_ids.len()];
                    let t0 = Instant::now();
                    if name.starts_with('A') || name.starts_with("B1") || name.starts_with("B4") {
                        let u: i64 = conn
                            .prepare_cached("SELECT usage_count FROM items WHERE id = ?1")
                            .unwrap()
                            .query_row(params![id], |r| r.get(0))
                            .unwrap();
                        let s = frequency_score(u as u64, now_ms, now_ms);
                        conn.prepare_cached("UPDATE items SET updated_at = ?1, frequency_score = ?2 WHERE id = ?3")
                            .unwrap()
                            .execute(params![now_ms, s, id])
                            .unwrap();
                    } else {
                        conn.prepare_cached("UPDATE items SET updated_at = ?1 WHERE id = ?2")
                            .unwrap()
                            .execute(params![now_ms, id])
                            .unwrap();
                        if name == "C3_C4_memcache_lazy_dirty" {
                            if let Some(&ci) = id_to_idx.get(id) {
                                full_cache[ci].updated_at_ms = now_ms;
                                dirty = true;
                            }
                        }
                    }
                    write_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                }
            }
            let wn = FileSizes::capture(&p).wal_bytes;
            if wn > wal_peak {
                wal_peak = wn;
            }
        }
        let total_wall_ms = t_all.elapsed().as_secs_f64() * 1000.0;
        let pm_d = ProcessMetrics::capture().delta(pm_start);
        let alloc_d = AllocSnapshot::capture().delta(alloc_start);
        let sql_end = SqliteDbCounters::capture(&conn, false);
        wal_checkpoint_truncate(&conn);
        let sz_end = FileSizes::capture(&p);

        let rt = TimingStats::from_samples_us(read_samples);
        let wt = TimingStats::from_samples_us(write_samples);
        let note = match name {
            "A2a_batched_reenc_every_read" => "exact, rewrites+re-encrypts all on every Home load",
            "A2c_split_plain_every_read" => "exact, rewrites plain rows on every Home load",
            "B1_mutation_only_stale" => "stale order on +30h clock drift",
            "B4_periodic_refresh_24h" => "stale up to 24h; 1 full rewrite+re-encrypt spike",
            "B5_sqlite_scalar_udf" => "exact, zero writes, proper OFFSET pagination",
            "C1_dynamic_full_sort" => "exact, zero writes, no cache",
            "C2_dynamic_topk50" => "exact, zero writes, no cache, top-K",
            "C3_C4_memcache_lazy_dirty" => "exact, zero writes, RAM cache + lazy dirty re-sort",
            _ => "",
        };

        results.push(SessionResult {
            strategy: name.to_string(),
            active_items: n,
            vault_state: "unlocked".to_string(),
            total_turns: turns.len(),
            total_wall_ms,
            read_p50_us: rt.p50_us,
            read_p95_us: rt.p95_us,
            read_p99_us: rt.p99_us,
            write_p50_us: wt.p50_us,
            write_p95_us: wt.p95_us,
            user_cpu_ms: (pm_d.user_us as f64) / 1000.0,
            sys_cpu_ms: (pm_d.sys_us as f64) / 1000.0,
            total_changes: sql_end.delta_changes(sql_start),
            db_bytes_start: sz_start.db_bytes,
            wal_bytes_peak: wal_peak,
            db_bytes_end_ckpt: sz_end.db_bytes,
            total_allocs: alloc_d.allocs,
            total_alloc_bytes: alloc_d.bytes_allocated,
            max_rss_bytes: ProcessMetrics::capture().max_rss_bytes,
            notes: note.to_string(),
        });
        drop(conn);
        let _ = std::fs::remove_file(&p);
    }
    results
}

/// 2-thread WAL contention testing BOTH `DEFERRED` (exposes upgrade SQLITE_BUSY)
/// and `BEGIN IMMEDIATE` (measures real writer blocking) vs B1 and C2.
pub fn run_contention_suite(fx: &FixtureSet) -> Vec<ContentionResult> {
    let n = fx.active_count;
    if n == 0 {
        return Vec::new();
    }
    let plain_ids: Vec<String> = fx
        .items
        .iter()
        .filter(|it| it.deleted_at_ms.is_none() && it.kind != ItemKind::Secret)
        .map(|it| it.id.clone())
        .collect();
    let reader_iters = if n >= 50_000 { 10 } else { 25 };
    let mut out = Vec::new();

    for &(name, master) in &[
        ("A2c_DEFERRED_vs_writer", &fx.persisted_idx_db),
        ("A2c_IMMEDIATE_vs_writer", &fx.persisted_idx_db),
        ("B1_read_only_vs_writer", &fx.persisted_idx_db),
        ("C2_dynamic_topk50_vs_writer", &fx.dynamic_cov_db),
    ] {
        let p = fx.work_copy(master, &format!("cont_{name}"));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_w = Arc::clone(&stop);
        let p_w = p.clone();
        let ids_w = plain_ids.clone();
        let is_persisted = name.starts_with('A') || name.starts_with('B');

        let writer = std::thread::spawn(move || {
            let conn = open_db(&p_w, SyncMode::Normal, true);
            let mut samples = Vec::new();
            let mut errors = 0usize;
            let mut retries = 0usize;
            let mut i = 0usize;
            while !stop_w.load(Ordering::Relaxed) {
                let id = &ids_w[i % ids_w.len()];
                let now = BASE_NOW_MS + (i as i64) * 1000;
                let t0 = Instant::now();
                let res = if is_persisted {
                    conn.prepare_cached("UPDATE items SET usage_count = usage_count + 1, frequency_score = ?1 WHERE id = ?2")
                        .and_then(|mut s| s.execute(params![frequency_score(1, now, now), id]))
                } else {
                    conn.prepare_cached("UPDATE items SET usage_count = usage_count + 1 WHERE id = ?1")
                        .and_then(|mut s| s.execute(params![id]))
                };
                match res {
                    Ok(_) => samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0),
                    Err(rusqlite::Error::SqliteFailure(err, _)) if err.code == ErrorCode::DatabaseBusy => {
                        retries += 1;
                    }
                    Err(_) => errors += 1,
                }
                i += 1;
                std::thread::sleep(Duration::from_millis(2));
            }
            (samples, errors, retries)
        });

        std::thread::sleep(Duration::from_millis(5));
        let mut r_conn = open_db(&p, SyncMode::Normal, true);
        let mut r_samples = Vec::with_capacity(reader_iters);
        let mut r_errors = 0usize;
        let mut r_retries = 0usize;

        for i in 0..reader_iters {
            let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
            let t0 = Instant::now();
            match name {
                "A2c_DEFERRED_vs_writer" | "A2c_IMMEDIATE_vs_writer" => {
                    let behavior = if name.contains("IMMEDIATE") {
                        TransactionBehavior::Immediate
                    } else {
                        TransactionBehavior::Deferred
                    };
                    let mut tx_ok = false;
                    match r_conn.transaction_with_behavior(behavior) {
                        Ok(tx) => {
                            let rows: Vec<(String, i64, i64)> = tx
                                .prepare_cached("SELECT id, usage_count, updated_at FROM items WHERE deleted_at IS NULL AND kind IN (0, 1)")
                                .unwrap()
                                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                                .unwrap()
                                .map(|r| r.unwrap())
                                .collect();
                            let mut failed = false;
                            {
                                let mut upd = tx
                                    .prepare_cached("UPDATE items SET frequency_score = ?1 WHERE id = ?2")
                                    .unwrap();
                                for (id, u, up) in rows {
                                    if let Err(e) = upd.execute(params![frequency_score(u as u64, up, now), id]) {
                                        if let rusqlite::Error::SqliteFailure(fe, _) = e {
                                            if fe.code == ErrorCode::DatabaseBusy {
                                                r_retries += 1;
                                            } else {
                                                r_errors += 1;
                                            }
                                        } else {
                                            r_errors += 1;
                                        }
                                        failed = true;
                                        break;
                                    }
                                }
                            }
                            if !failed {
                                if tx.commit().is_err() {
                                    r_errors += 1;
                                } else {
                                    tx_ok = true;
                                }
                            }
                        }
                        Err(rusqlite::Error::SqliteFailure(fe, _)) if fe.code == ErrorCode::DatabaseBusy => {
                            r_retries += 1;
                        }
                        Err(_) => r_errors += 1,
                    }
                    if tx_ok {
                        let ids = query_persisted_page(&r_conn, PAGE_SIZE, 0, None);
                        black_box(fetch_page_cards(&r_conn, &ids, None).len());
                        r_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                    }
                }
                "B1_read_only_vs_writer" => {
                    let ids = query_persisted_page(&r_conn, PAGE_SIZE, 0, None);
                    black_box(fetch_page_cards(&r_conn, &ids, None).len());
                    r_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                }
                "C2_dynamic_topk50_vs_writer" => {
                    let meta = fetch_plain_rank_meta(&r_conn);
                    let ids = rank_dynamic_ids(&meta, None, now, Some(PAGE_SIZE));
                    black_box(fetch_page_cards(&r_conn, &ids, None).len());
                    r_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                }
                _ => unreachable!(),
            }
        }
        stop.store(true, Ordering::Relaxed);
        let (w_samples, w_errors, w_retries) = writer.join().expect("join writer");
        drop(r_conn);
        let _ = std::fs::remove_file(&p);

        out.push(ContentionResult {
            strategy: name.to_string(),
            active_items: n,
            reader_iters,
            writer_commits: w_samples.len(),
            reader_timing: TimingStats::from_samples_us(r_samples),
            writer_timing: TimingStats::from_samples_us(w_samples),
            reader_errors: r_errors,
            writer_errors: w_errors,
            writer_busy_retries: w_retries,
            reader_busy_retries: r_retries,
        });
    }
    out
}

pub fn run_profile_target(fx: &FixtureSet, scenario: &str, iters: usize) {
    let p = match scenario {
        "a2a" | "a2c" | "b1" => fx.work_copy(&fx.persisted_idx_db, "prof"),
        "b5" => fx.work_copy(&fx.dynamic_plain_db, "prof"),
        _ => fx.work_copy(&fx.dynamic_cov_db, "prof"),
    };
    let mut conn = open_db(&p, SyncMode::Normal, true);
    let mut cipher = default_cipher();
    let mut secrets = load_unlocked_secrets(&conn, &cipher);
    let plain_meta = fetch_plain_rank_meta(&conn);
    let full_meta = build_memcache(&plain_meta, Some(&secrets));

    eprintln!(
        "PROFILE pid={} scenario={} size={} iters={}",
        std::process::id(),
        scenario,
        fx.active_count,
        iters
    );
    let t0 = Instant::now();
    for i in 0..iters {
        let now = BASE_NOW_MS + ((i as i64) + 1) * 1000;
        let out = match scenario {
            "a2a" => {
                refresh_persisted_scores_batched(&mut conn, now, false, Some(&mut secrets), Some(&mut cipher));
                let ids = query_persisted_page(&conn, PAGE_SIZE, 0, Some(&secrets));
                fetch_page_cards(&conn, &ids, Some(&secrets)).len()
            }
            "a2c" => {
                refresh_persisted_scores_batched(&mut conn, now, false, None, None);
                let ids = query_persisted_page(&conn, PAGE_SIZE, 0, None);
                fetch_page_cards(&conn, &ids, None).len()
            }
            "b1" => {
                let ids = query_persisted_page(&conn, PAGE_SIZE, 0, Some(&secrets));
                fetch_page_cards(&conn, &ids, Some(&secrets)).len()
            }
            "b5" => {
                let ids = query_sql_udf_page(&conn, now, PAGE_SIZE, 0, Some(&secrets));
                fetch_page_cards(&conn, &ids, Some(&secrets)).len()
            }
            "c1" => {
                let meta = fetch_plain_rank_meta(&conn);
                let mut ids = rank_dynamic_ids(&meta, Some(&secrets), now, None);
                ids.truncate(PAGE_SIZE);
                fetch_page_cards(&conn, &ids, Some(&secrets)).len()
            }
            "c2" => {
                let meta = fetch_plain_rank_meta(&conn);
                let ids = rank_dynamic_ids(&meta, Some(&secrets), now, Some(PAGE_SIZE));
                fetch_page_cards(&conn, &ids, Some(&secrets)).len()
            }
            "c3" => {
                let ids = rank_dynamic_indices(&full_meta, now, Some(PAGE_SIZE));
                fetch_page_cards(&conn, &ids, Some(&secrets)).len()
            }
            other => panic!("unknown profile scenario: {other}"),
        };
        black_box(out);
    }
    eprintln!(
        "PROFILE_DONE scenario={} elapsed_ms={:.2}",
        scenario,
        t0.elapsed().as_secs_f64() * 1000.0
    );
    drop(conn);
    let _ = std::fs::remove_file(&p);
}
