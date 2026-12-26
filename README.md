# frequency-score-bench

Cross-platform empirical benchmark and profiler suite comparing persistence, indexing, and ranking strategies for a time-decaying item frequency score backed by SQLite (WAL mode) and XChaCha20-Poly1305 encrypted payloads.

## Ranking Model

Given `usage_count` (cumulative integer), `updated_at` (UTC epoch ms), and evaluation time `now` (UTC epoch ms), with constants `update_weight = 1.0` and `update_half_life = 7 days` (`604_800_000 ms`):

```text
update_age = max(0, now - updated_at)
recency = update_weight * exp(-ln(2) * update_age / update_half_life)
frequency_score = ln(1 + usage_count) + recency
```

Unfiltered primary ordering: `(pinned DESC, frequency_score DESC, updated_at DESC, id ASC)`.

## Dataset Specification

Deterministic SplitMix64 seed producing identical rows across every OS and architecture:

- Active counts: `N = 0, 1_000, 10_000, 50_000`
- Soft-deleted rows (filtered by `WHERE deleted_at IS NULL`): `+5%`
- Item mix: 45% notes (400–2,400 B body), 35% snippets (200–1,200 B code), 20% secrets (1–4 ordered label/value fields + metadata serialized to JSON and encrypted with XChaCha20-Poly1305, 24 B nonce, 16 B tag, AAD `fsb:v1:{kind}:{id}`)
- Pinned rate: ~5% of active items
- Secret rows store `title`, `description`, `tags`, `pinned`, `usage_count` (and in persisted variants `frequency_score`) strictly inside the encrypted ciphertext
- Outlier suite (`N = 10_000`): 2% of notes carry ~100–120 KiB bodies to force SQLite overflow pages
- Filter + FTS5 suite (`N = 10_000`): normalized `tags` + `item_tags` join tables and an `items_fts` FTS5 virtual table (`unicode61`)

## Strategy Glossary

Unless marked `locked` or `pure CPU`, each measured iteration performs an end-to-end page-1 load: rank active items (notes + snippets + unlocked secrets), take top 50 IDs, and hydrate those 50 rows from SQLite (`substr(body, 1, 180)`).

### Family A — Persist `frequency_score` in SQLite, rewrite on every read

| Label | Description |
| --- | --- |
| `A1_naive_per_row_update_reenc` | Loops through active plain rows with individual autocommit `UPDATE`s, re-encrypts each unlocked secret individually, then queries top 50 and merges secrets. |
| `A2a_batched_idx_reenc_normal` | Single transaction `UPDATE` + XChaCha20-Poly1305 re-encryption of unlocked secrets, indexed (`idx_items_home_freq`), `synchronous=NORMAL`, `secure_delete=ON`. |
| `A2a_batched_idx_reenc_syncFULL` | Same as `A2a`, with `PRAGMA synchronous = FULL`. |
| `A2a_batched_idx_reenc_fullfsync` | Same as `A2a`, with `PRAGMA synchronous = FULL` and `PRAGMA fullfsync = ON` (enforces `F_FULLFSYNC` on macOS). |
| `A2a_batched_idx_reenc_secDelOFF` | Same as `A2a`, with `PRAGMA secure_delete = OFF`. |
| `A2a_batched_redecrypt_from_db` | Worst-case `A2a`: re-reads and decrypts every secret row from SQLite before updating `frequency_score` and re-encrypting. |
| `A2b_batched_noidx_reenc` | Same as `A2a`, without `idx_items_home_freq` (temp B-tree sort instead of maintaining the score index). |
| `A2c_batched_idx_locked` | Batched transaction updating plain rows only (vault locked; zero secret rows touched). |
| `A2c_split_no_secret_reenc` | Hybrid: rewrites plain rows in SQLite on every read, computes secret scores in RAM only (no re-encryption). |
| `A2d_batched_same_timestamp_noop` | Frozen `now_ms`; scans every row and skips `UPDATE` when the score is unchanged. |
| `A5_eager_body_fetch_and_sort` | Anti-pattern control: `SELECT`s full `body` for every row prior to sorting dynamically. |

### Family B — Persist `frequency_score` on mutation (or compute inside SQLite)

| Label | Description |
| --- | --- |
| `B1_mutation_only_idx` | Zero writes on read; indexed SQL `ORDER BY` (plus secret merge when unlocked). Goes stale as wall-clock time advances. |
| `B2_mutation_only_noidx` | Same as `B1`, without `idx_items_home_freq` (full scan + temp B-tree sort). Stale on clock drift. |
| `B4_periodic_refresh_24h` | Session-only branch: behaves like `B1` until `now - last_refresh >= 24h`, then triggers one full `A2a` batch rewrite. |
| `B5_sqlite_scalar_udf` | Zero writes, exact scores: registers Rust scalar function `freq_score(usage_count, updated_at, now_ms)` in SQLite `ORDER BY`. |
| `B5_sqlite_native_math` | Zero writes, exact scores: uses SQLite's built-in C `ln()`/`exp()` when compiled with `SQLITE_ENABLE_MATH_FUNCTIONS`. |

### Family C — Do NOT persist `frequency_score`; compute dynamically in Rust

| Label | Description |
| --- | --- |
| `C1_dynamic_full_sort_plain` | Fetches `(id, pinned, usage_count, updated_at)` via table scan, merges unlocked secrets, computes exact scores, runs full `sort_unstable_by`, hydrates top 50. |
| `C1_dynamic_full_sort_cov` | Same as `C1_plain`, backed by covering index `idx_items_rank_meta (deleted_at, kind, pinned, usage_count, updated_at, id)`. |
| `C2_dynamic_topk50_cov` | Same covering-index fetch as `C1_cov`, using `select_nth_unstable_by(50)` instead of full sort. |
| `C3a_memcache_full_sort` | Keeps `(id, pinned, usage_count, updated_at)` cached in RAM; recomputes scores without cloning UUIDs, runs full sort, hydrates top 50. |
| `C3a_memcache_topk50` | Same RAM metadata cache, using `select_nth_unstable_by(50)`. |
| `C3b_memcache_factored_topk50` | Same RAM cache, precomputing `ln(1 + usage_count)` and `exp(k * updated_at)` per item and multiplying by one `exp(-k * now)` per refresh. |
| `C3_pure_cpu_*` / `C3b_pure_cpu_*` | Compute-only controls with no SQLite page-1 hydration. |
| `C4_cached_ids_page1_hydrate` | Reuses cached sorted `Vec<String>` IDs (zero math, zero sort); hydrates 50 visible rows from SQLite. |
| `C3_C4_memcache_lazy_dirty` | Session-only branch combining `C3a` (dirty flag re-sort on Home load) + `C4` (slice cached IDs on pagination). |
| `Vault_unlock_decrypt_all_secrets` | One-time unlock measurement: reads and decrypts all 20% secret rows (excludes KDF/Argon2id). |

## Cross-Platform CI Matrix

| Platform | Runner | Standard Cargo (LLVM) | `0xtlt/forge` (non-LLVM) |
| --- | --- | --- | --- |
| Linux x86_64 | `ubuntu-latest` | Yes | Yes (cold + warm store) |
| Linux ARM64 | `ubuntu-24.04-arm` | Yes | Yes (cold + warm store) |
| Windows x86_64 | `windows-latest` | Yes | Yes (experimental flag, cold + warm store) |
| Windows ARM64 | `windows-11-arm` | Yes | No prebuilt v0.2.4 host archive |
| macOS ARM64 | `macos-latest` | Yes | Yes (cold + warm store) |
| macOS x86_64 (Intel) | `macos-15-intel` | Yes | No prebuilt v0.2.4 host archive |

## Known Caveats

1. `C7_cold_conn_*` resets SQLite's page and prepared-statement cache via fresh `Connection::open()`; OS page cache remains warm unless purged with elevated privileges.
2. GitHub-hosted runners are shared virtualized machines; expect moderate run-to-run variance on tail latencies (`p99`) and disk write throughput.
3. `Vault_unlock_decrypt_all_secrets` measures SQLite read + XChaCha20-Poly1305 decryption only; password KDF (e.g., Argon2id) is orthogonal and shared across all strategies.
4. `CountingAlloc` tracks Rust heap allocations only; SQLite C heap allocations are recorded separately via `sqlite3_status64`.
5. No GUI framework rendering cost is included; visible-card UI layout and rendering add identical overhead on top of every strategy.
6. `0xtlt/forge` runs with `FORGE_NO_LLVM_FALLBACK=1` so any backend incompatibility fails loudly instead of silently falling back to LLVM.

## Observed Cross-Platform Results

*Pending first GitHub Actions matrix completion. Results will be populated directly from workflow artifacts.*
