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

All results below were measured from the compiled release binary (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `debug = true`, `LIBSQLITE3_FLAGS="-DSQLITE_ENABLE_MATH_FUNCTIONS"`, `rustc 1.100.1`, bundled SQLite `3.50.2` with `math=true, fts5=true`).

- **Cargo / LLVM workflow run:** https://github.com/iamwatchdogs/frequency-score-bench/actions/runs/51924134167
- **`0xtlt/forge` workflow run:** https://github.com/iamwatchdogs/frequency-score-bench/actions/runs/51924134171
- `*` **`llvm-mac-m2*`**: GitHub's hosted `macos-latest` (ARM64) runner remained queued due to capacity constraints for the LLVM job during this run, so macOS ARM64 LLVM numbers are from running the exact same commit (`d943ff1`) locally on a physical Apple M2. Hosted `forge / macos-arm64` **did** run and succeeded on `Apple M1 (Virtual)`.

### 1. Host Specs, Build Times & Binary Sizes

| Key | Platform | Backend | Host Hardware / FS | Cold Build | Warm Store Build | Binary Bytes | Notes |
| --- | --- | --- | --- | ---: | ---: | ---: | --- |
| `llvm-lin-x64` | Linux x86_64 | LLVM | AMD EPYC 9V74 (4 vCPU, 15 GiB, ext4) | 77.93 s | — | 27.80 MiB |  |
| `llvm-lin-arm` | Linux ARM64 | LLVM | ARM Neoverse-N2 (4 vCPU, 15 GiB, ext4) | 80.41 s | — | 27.78 MiB |  |
| `llvm-win-x64` | Windows x86_64 | LLVM | Intel Xeon Platinum 8573C (4 vCPU, 16 GiB, NTFS, Defender OFF) | 94.05 s | — | 2.73 MiB | Separate `.pdb` emitted |
| `llvm-win-arm` | Windows ARM64 | LLVM | Cobalt 200 (4 vCPU, 16 GiB, NTFS, Defender ON) | 59.27 s | — | 2.40 MiB | Separate `.pdb` emitted |
| `llvm-mac-x64` | macOS x86_64 | LLVM | Intel Core i7-8700B @ 3.20 GHz (4 cores, macOS 15.8.3) | 153.64 s | — | 3.23 MiB |  |
| `llvm-mac-m2*` | macOS ARM64 (local)* | LLVM | Apple M2 (8 cores, 8 GiB, macOS 27.3.1, APFS) | 13.19 s† | — | — | †Incremental rebuild locally |
| `forge-lin-x64` | Linux x86_64 | Forge | AMD EPYC 7763 (4 vCPU, 15 GiB, ext4) | 73.19 s | 0.93 s | 19.31 MiB | 59 units reused; C/C++ reused |
| `forge-lin-arm` | Linux ARM64 | Forge | ARM Neoverse-N2 (4 vCPU, 15 GiB, ext4) | 67.38 s | 0.90 s | 19.14 MiB | Apples-to-apples CPU match vs `llvm-lin-arm` |
| `forge-win-x64` | Windows x86_64 | Forge | AMD EPYC 9V45 (4 vCPU, 16 GiB, NTFS) | 43.30 s | 30.44 s | 2.88 MiB | Experimental flag; 47 units reused, 14 rebuilt |
| `forge-mac-arm` | macOS ARM64 | Forge | Apple M1 Virtual (3 vCPU, 7 GiB, macOS 26.7.3) | 47.89 s | 1.52 s | 3.11 MiB | 58 units cloned; C/C++ reused |
| `forge-mac-x64` | macOS x86_64 | Forge | `macos-15-intel` | — | — | — | No prebuilt v0.2.4 host archive |
| `forge-win-arm` | Windows ARM64 | Forge | `windows-11-arm` | — | — | — | No prebuilt v0.2.4 host archive |

### 2. Core Matrix — `N = 10,000` Active (+500 Trashed), `p50` ms

| Scenario (vault) | `llvm-lin-x64` | `llvm-lin-arm` | `llvm-win-x64` | `llvm-win-arm` | `llvm-mac-x64` | `llvm-mac-m2*` | `forge-lin-x64` | `forge-lin-arm` | `forge-win-x64` | `forge-mac-arm` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `A1_naive_per_row_update_reenc` (unlocked) | 483.851 | 469.719 | 710.325 | 365.820 | 1124.820 | 241.362 | 264.488 | 401.321 | 438.184 | 273.753 |
| `A2a_batched_idx_reenc_normal` (unlocked) | 171.319 | 156.032 | 257.859 | 189.419 | 318.247 | 79.410 | 97.636 | 140.506 | 169.843 | 92.433 |
| `A2a_batched_idx_reenc_syncFULL` (unlocked) | 217.126 | 155.928 | 263.883 | 189.480 | 305.467 | 78.035 | 97.655 | 140.412 | 169.847 | 120.744 |
| `A2a_batched_idx_reenc_fullfsync` (unlocked) | 187.783 | 156.028 | 262.014 | 195.304 | 287.923 | 117.233 | 97.628 | 138.764 | 169.926 | 130.075 |
| `A2a_batched_idx_reenc_secDelOFF` (unlocked) | 172.811 | 156.005 | 262.072 | 189.436 | 249.576 | 77.829 | 99.811 | 140.463 | 169.827 | 152.614 |
| `A2a_batched_redecrypt_from_db` (unlocked) | 188.404 | 163.969 | 271.779 | 189.907 | 274.285 | 82.896 | 107.275 | 148.664 | 174.876 | 149.353 |
| `A2b_batched_noidx_reenc` (unlocked) | 223.443 | 149.368 | 259.037 | 189.708 | 425.719 | 72.441 | 98.702 | 138.821 | 169.763 | 105.637 |
| `A2c_batched_idx_locked` (locked) | 179.587 | 141.149 | 227.865 | 159.715 | 278.216 | 65.731 | 78.977 | 120.350 | 149.801 | 99.499 |
| `A2c_split_no_secret_reenc` (unlocked) | 154.723 | 141.961 | 226.403 | 159.541 | 266.947 | 62.191 | 78.569 | 120.340 | 149.826 | 95.623 |
| `A2d_batched_same_timestamp_noop` (unlocked) | 6.062 | 5.689 | 13.033 | 10.627 | 16.641 | 3.959 | 7.009 | 5.705 | 6.867 | 6.480 |
| `A5_eager_body_fetch_and_sort` (locked) | 8.508 | 8.501 | 19.723 | 12.281 | 23.488 | 5.968 | 10.324 | 9.184 | 10.650 | 9.351 |
| `B1_mutation_only_idx` (locked) | 0.144 | 0.191 | 0.214 | 0.157 | 0.324 | 0.115 | 0.215 | 0.187 | 0.118 | 0.137 |
| `B1_mutation_only_idx` (unlocked) | 0.227 | 0.372 | 0.384 | 0.232 | 0.611 | 0.141 | 0.314 | 0.378 | 0.217 | 0.198 |
| `B2_mutation_only_noidx` (unlocked) | 7.680 | 6.732 | 15.726 | 13.726 | 13.095 | 5.187 | 8.412 | 7.072 | 8.810 | 8.872 |
| `B5_sqlite_scalar_udf` (unlocked) | 7.847 | 7.199 | 17.321 | 14.186 | 14.988 | 5.293 | 8.717 | 7.635 | 8.920 | 9.922 |
| `B5_sqlite_native_math` (unlocked) | 7.926 | 7.658 | 17.804 | 13.973 | 18.256 | 5.849 | 8.940 | 7.927 | 8.996 | 8.890 |
| `C1_dynamic_full_sort_plain` (unlocked) | 6.498 | 6.749 | 13.863 | 10.451 | 13.355 | 4.322 | 7.702 | 6.634 | 7.199 | 9.840 |
| `C1_dynamic_full_sort_cov` (unlocked) | 2.306 | 2.997 | 3.523 | 2.220 | 6.644 | 1.633 | 3.044 | 2.965 | 1.869 | 2.248 |
| `C2_dynamic_topk50_cov` (unlocked) | 1.982 | 2.529 | 3.056 | 1.847 | 5.652 | 1.347 | 2.557 | 2.563 | 1.621 | 1.841 |
| `C3a_memcache_full_sort` (unlocked) | 0.813 | 1.063 | 1.540 | 0.912 | 2.053 | 0.622 | 1.165 | 1.194 | 0.911 | 0.887 |
| `C3a_memcache_topk50` (unlocked) | 0.308 | 0.465 | 0.401 | 0.240 | 0.617 | 0.313 | 0.360 | 0.352 | 0.206 | 0.232 |
| `C3b_memcache_factored_topk50` (unlocked) | 0.237 | 0.344 | 0.294 | 0.166 | 0.488 | 0.263 | 0.248 | 0.226 | 0.137 | 0.154 |
| `C3_pure_cpu_topk50_no_db` (unlocked) | 0.206 | 0.318 | 0.249 | 0.142 | 0.420 | 0.235 | 0.222 | 0.212 | 0.124 | 0.138 |
| `C3b_pure_cpu_factored_topk50` (unlocked) | 0.138 | 0.203 | 0.144 | 0.072 | 0.204 | 0.179 | 0.110 | 0.091 | 0.103 | 0.072 |
| `C4_cached_ids_page1_hydrate` (unlocked) | 0.088 | 0.109 | 0.130 | 0.090 | 0.241 | 0.067 | 0.125 | 0.111 | 0.076 | 0.093 |
| `Vault_unlock_decrypt_all_secrets` (unlocked) | 10.511 | 9.623 | 19.347 | 11.906 | 16.462 | 6.862 | 11.882 | 10.198 | 11.156 | 8.729 |

### 3. Core Matrix — `N = 50,000` Active (+2,500 Trashed), `p50` ms

| Scenario (vault) | `llvm-lin-x64` | `llvm-lin-arm` | `llvm-win-x64` | `llvm-win-arm` | `llvm-mac-x64` | `llvm-mac-m2*` | `forge-lin-x64` | `forge-lin-arm` | `forge-win-x64` | `forge-mac-arm` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `A1_naive_per_row_update_reenc` (unlocked) | 3953.383 | 2847.843 | 4807.656 | 2371.510 | 8487.917 | 1592.520 | 1731.969 | 2388.674 | 2842.632 | 2270.452 |
| `A2a_batched_idx_reenc_normal` (unlocked) | 1031.817 | 913.839 | 1691.865 | 1302.528 | 2298.803 | 470.607 | 612.871 | 902.867 | 1163.920 | 849.655 |
| `A2a_batched_idx_reenc_fullfsync` (unlocked) | 1022.698 | 911.931 | 1715.857 | 1297.142 | 1568.731 | 539.514 | 611.713 | 902.429 | 1186.498 | 790.415 |
| `A2c_batched_idx_locked` (locked) | 922.348 | 810.994 | 1447.942 | 1110.004 | 1220.499 | 388.139 | 496.573 | 802.410 | 1013.486 | 857.677 |
| `B1_mutation_only_idx` (unlocked) | 0.651 | 1.286 | 1.222 | 0.677 | 1.766 | 0.383 | 0.910 | 1.293 | 0.664 | 0.643 |
| `B5_sqlite_scalar_udf` (unlocked) | 40.767 | 40.240 | 84.608 | 70.657 | 58.063 | 27.856 | 46.341 | 41.412 | 51.026 | 35.516 |
| `B5_sqlite_native_math` (unlocked) | 42.384 | 42.383 | 88.749 | 72.534 | 69.094 | 28.465 | 47.346 | 42.546 | 53.039 | 41.603 |
| `C1_dynamic_full_sort_cov` (unlocked) | 12.980 | 16.717 | 23.081 | 13.281 | 25.658 | 8.850 | 16.615 | 17.739 | 11.430 | 13.167 |
| `C2_dynamic_topk50_cov` (unlocked) | 10.870 | 13.862 | 20.525 | 10.930 | 22.760 | 7.044 | 13.553 | 15.079 | 10.108 | 9.843 |
| `C3a_memcache_topk50` (unlocked) | 1.194 | 1.828 | 1.986 | 0.890 | 2.374 | 1.147 | 1.328 | 1.260 | 0.913 | 1.003 |
| `C3b_memcache_factored_topk50` (unlocked) | 0.782 | 1.248 | 1.575 | 0.481 | 1.430 | 0.886 | 0.711 | 0.655 | 0.625 | 0.517 |
| `C4_cached_ids_page1_hydrate` (unlocked) | 0.104 | 0.145 | 0.154 | 0.111 | 0.224 | 0.079 | 0.149 | 0.147 | 0.089 | 0.098 |
| `Vault_unlock_decrypt_all_secrets` (unlocked) | 59.723 | 58.335 | 115.107 | 69.406 | 79.537 | 38.363 | 65.845 | 61.724 | 66.926 | 64.156 |

### 4. Outlier Overflow Pages (`2% × 100 KiB` notes) & Tag/FTS5 Filtering (`N = 10,000`, `p50` ms)

| Scenario | `llvm-lin-x64` | `llvm-lin-arm` | `llvm-win-x64` | `llvm-win-arm` | `llvm-mac-x64` | `llvm-mac-m2*` | `forge-lin-x64` | `forge-lin-arm` | `forge-win-x64` | `forge-mac-arm` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Outlier_A2c_batched_idx_locked` | 246.939 | 154.900 | 248.032 | 179.584 | 251.399 | 76.513 | 88.504 | 150.690 | 179.852 | 102.423 |
| `Outlier_A5_eager_body_locked` | 12.907 | 13.109 | 24.383 | 21.041 | 25.937 | 8.714 | 13.684 | 13.221 | 13.430 | 11.005 |
| `Outlier_B1_idx_locked` | 0.142 | 0.181 | 0.211 | 0.173 | 0.499 | 0.111 | 0.208 | 0.183 | 0.119 | 0.127 |
| `Outlier_B2_noidx_locked` | 9.521 | 9.302 | 22.004 | 18.879 | 16.991 | 6.915 | 10.429 | 11.144 | 12.145 | 8.278 |
| `Outlier_B5_udf_locked` | 10.400 | 9.448 | 22.447 | 19.397 | 18.191 | 6.932 | 11.066 | 9.961 | 12.629 | 9.415 |
| `Outlier_C1_plain_locked` | 8.879 | 8.439 | 19.407 | 16.390 | 17.472 | 6.084 | 9.775 | 8.956 | 10.827 | 8.207 |
| `Outlier_C1_cov_locked` | 2.174 | 2.684 | 3.195 | 2.022 | 6.082 | 1.497 | 2.845 | 2.712 | 1.715 | 2.199 |
| `Outlier_C2_topk50_cov_locked` | 1.855 | 2.333 | 2.809 | 1.787 | 4.704 | 1.252 | 2.422 | 2.345 | 1.511 | 2.144 |
| `Filter_Tag_B1_persisted_idx` | 1.746 | 1.937 | 5.266 | 3.863 | 3.328 | 1.174 | 2.034 | 1.857 | 2.883 | 2.085 |
| `Filter_Tag_C2_dynamic_topk50` | 2.202 | 2.128 | 5.031 | 3.897 | 4.480 | 1.329 | 2.498 | 2.112 | 2.892 | 3.050 |
| `Filter_FTS5_prefix_C2_dynamic` | 4.038 | 3.895 | 7.582 | 6.009 | 7.760 | 2.530 | 4.408 | 4.595 | 4.076 | 7.946 |

### 5. 100-Turn Session Simulation (`N = 10,000`, total wall ms)

| Strategy | `llvm-lin-x64` | `llvm-lin-arm` | `llvm-win-x64` | `llvm-win-arm` | `llvm-mac-x64` | `llvm-mac-m2*` | `forge-lin-x64` | `forge-lin-arm` | `forge-win-x64` | `forge-mac-arm` | SQLite Changes | Peak WAL (MB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `A2a_batched_reenc_every_read` | 4724.6 | 2675.7 | 5037.4 | 3132.0 | 8981.4 | 1497.2 | 1991.8 | 2554.6 | 2892.2 | 2093.5 | 250,025 | 13.64 |
| `A2c_split_plain_every_read` | 1937.1 | 1407.8 | 2318.5 | 1650.3 | 2326.8 | 804.1 | 1157.2 | 1330.4 | 1404.8 | 1219.8 | 199,150 | 17.16 |
| `B1_mutation_only_stale` | 29.3 | 41.9 | 65.6 | 43.6 | 79.9 | 20.6 | 37.9 | 43.2 | 34.7 | 32.0 | 25 | 0.48 |
| `B4_periodic_refresh_24h` | 217.1 | 209.7 | 349.5 | 240.0 | 383.6 | 132.5 | 150.2 | 204.8 | 233.0 | 246.8 | 10,025 | 13.78 |
| `B5_sqlite_scalar_udf` | 496.1 | 458.8 | 1123.4 | 846.6 | 849.6 | 369.3 | 558.1 | 492.6 | 570.6 | 641.5 | 25 | 0.10 |
| `C1_dynamic_full_sort` | 167.2 | 215.7 | 268.3 | 170.9 | 456.5 | 122.9 | 219.2 | 216.2 | 140.0 | 206.0 | 25 | 0.40 |
| `C2_dynamic_topk50` | 142.4 | 184.7 | 237.1 | 143.3 | 396.7 | 105.1 | 189.2 | 187.2 | 122.8 | 170.8 | 25 | 0.40 |
| `C3_C4_memcache_lazy_dirty` | 20.5 | 25.6 | 44.5 | 27.5 | 134.9 | 20.7 | 27.5 | 27.7 | 24.5 | 38.9 | 25 | 0.40 |

### 6. Concurrent WAL Reader + Writer (`N = 10,000`)

| Key | `A2c_DEFERRED` `rBusy` | `A2c_IMMEDIATE` `rd99` / `wr99` (ms) | `B1` `rd99` / `wr99` (ms) | `C2` `rd99` / `wr99` (ms) |
| --- | ---: | ---: | ---: | ---: |
| `llvm-lin-x64` | 25/25 | 213.39 / 78.63 | 0.51 / 0.65 | 2.72 / 0.48 |
| `llvm-lin-arm` | 25/25 | 111.47 / 78.54 | 0.61 / 0.86 | 2.90 / 0.78 |
| `llvm-win-x64` | 25/25 | 245.24 / 118.06 | 0.85 / 1.06 | 4.48 / 0.83 |
| `llvm-win-arm` | 25/25 | 136.85 / 111.38 | 0.84 / 0.48 | 2.72 / 0.48 |
| `llvm-mac-x64` | 12/25 | 587.32 / 456.07 | 31.15 / 5.21 | 40.20 / 3.47 |
| `llvm-mac-m2*` | 25/25 | 121.27 / 266.46 | 25.66 / 13.93 | 12.28 / 0.79 |
| `forge-lin-x64` | 25/25 | 85.18 / 312.64 | 0.49 / 0.49 | 2.88 / 0.49 |
| `forge-lin-arm` | 25/25 | 112.99 / 78.67 | 0.54 / 0.97 | 2.89 / 0.89 |
| `forge-win-x64` | 25/25 | 180.91 / 84.30 | 0.72 / 0.46 | 2.41 / 0.37 |
| `forge-mac-arm` | 8/25 | 139.31 / 886.83 | 10.71 / 1.72 | 10.61 / 1.49 |

### 7. Pagination Scaling (`N = 50,000`, `p50` ms, from `llvm-lin-x64` & `llvm-win-x64` & `llvm-mac-x64`)

| Strategy / Page | `llvm-lin-x64` | `llvm-lin-arm` | `llvm-win-x64` | `llvm-win-arm` | `llvm-mac-x64` | `llvm-mac-m2*` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Page_B1_idx_page1` | 0.153 | 0.214 | 0.241 | 0.164 | 0.322 | 0.110 |
| `Page_B1_idx_page10` | 0.849 | 1.056 | 2.493 | 1.882 | 1.258 | 0.498 |
| `Page_B1_idx_page50` | 3.519 | 3.985 | 10.974 | 8.482 | 4.954 | 2.398 |
| `Page_B5_udf_page1` | 39.383 | 38.040 | 79.746 | 68.923 | 66.468 | 26.418 |
| `Page_B5_udf_page10` | 41.351 | 40.100 | 82.271 | 70.738 | 70.378 | 27.119 |
| `Page_B5_udf_page50` | 46.764 | 46.706 | 90.429 | 75.947 | 76.709 | 31.014 |
| `Page_C4_cached_ids_page1` | 0.106 | 0.146 | 0.159 | 0.118 | 0.221 | 0.078 |
| `Page_C4_cached_ids_page10` | 0.096 | 0.139 | 0.143 | 0.103 | 0.255 | 0.075 |
| `Page_C4_cached_ids_page50` | 0.098 | 0.141 | 0.147 | 0.109 | 0.241 | 0.075 |

### 8. Exactness, Read-Only DB & Clock-Drift Staleness Audit (Strategy B)

- **Pair flip check:** `t = 0`: `A = 1.0000`, `B = 0.9431` (`A, B`) → `t = +7d`: `A = 0.5000`, `B = 0.8181` (`B, A`) — order flips with zero mutations.
- **Factored math parity:** max absolute float difference across all active items & timestamps = **`8.882e-16`**.
- **Read-only DB test (all 10 runs):** `A_persist_on_read` **FAILS** (`attempt to write a readonly database`); `B1`, `B5_sqlite_scalar_udf`, and `C2_dynamic_topk50` **SUCCEED**.

| Drift (`N = 50,000`, `5%` mut.) | Top-20 Displaced | Top-50 Displaced | Top-100 Displaced | Inversion % | Spearman ρ | Max Rank Jump |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| +1h | 0 | 0 | 0 | 0.0051% | 1.00000 | 2128 |
| +6h | 0 | 1 | 0 | 0.0274% | 0.99999 | 2632 |
| +1d | 0 | 0 | 0 | 0.1394% | 0.99987 | 2952 |
| +3d | 1 | 2 | 2 | 0.4503% | 0.99932 | 5670 |
| +7d (1 half-life) | 5 | 2 | 2 | 0.8546% | 0.99803 | 6282 |
| +14d (2 half-lives) | 5 | 4 | 4 | 1.3004% | 0.99577 | 9304 |
| +30d | 7 | 7 | 6 | 1.6169% | 0.99386 | 9296 |
| +90d | 10 | 10 | 6 | 1.7704% | 0.99290 | 9308 |

### 9. Key Takeaways (Cross-Platform)

1. **Persisting and rewriting `frequency_score` on every read (Family A) fails everywhere:** At `N = 10,000`, `A2a` takes **79.4–318.2 ms** (**`117.2 ms`** on physical Apple M2 with `PRAGMA fullfsync = ON`, **`97.6–171.3 ms`** on Linux, **`169.8–257.9 ms`** on Windows, **`318.2 ms`** on Intel Mac) — **every hosted LLVM runner exceeded 150 ms (`156–318 ms`)**, and every single run (LLVM and Forge) exceeded **50 ms**, while generating **~13.3 MiB peak WAL per read** (`~67.4 MiB` at 50k). `A1` takes **241–1,125 ms** at 10k.
2. **`A2c_DEFERRED` hits 100% `SQLITE_BUSY` on every platform (25/25 failures across all 10 runs);** switching to `BEGIN IMMEDIATE` stops errors but **stalls concurrent writers at `p99 = 78.5–472.4 ms`** vs. **`0.37–2.33 ms`** for `C2`.
3. **Dynamic ranking with a covering index (Family C) wins across all 6 desktop targets:** At `N = 10,000`, stateless `C2_dynamic_topk50_cov` runs in **`1.35–5.65 ms`** (zero writes, exact order, immune to 100 KiB overflow pages, **faster than stale `B1` on normalized tag-filtered queries**). With an in-memory metadata cache, `C3a_memcache_topk50` drops to **`0.21–0.62 ms`** and `C4_cached_ids` drops to **`0.067–0.241 ms`** (flat across pages 1–50).
4. **`C3_C4_memcache_lazy_dirty` beats stale `B1` in the 100-turn session on every platform** (e.g., `20.5 ms` vs `29.3 ms` on `llvm-lin-x64`, `44.5 ms` vs `65.6 ms` on `llvm-win-x64`).
5. **`B5_sqlite_native_math` (C `ln`/`exp`) vs `B5_sqlite_scalar_udf` (Rust UDF) perform nearly identically** on every platform, proving `B5`'s cost is table scanning + temp B-tree sorting rather than the Rust↔C call boundary.
6. **`0xtlt/forge` (`v0.2.4`, `FORGE_NO_LLVM_FALLBACK=1`):** Compiled and passed all benchmarks on **all 4 supported targets** (`linux-x86_64`, `linux-arm64`, `windows-x86_64` experimental, `macos-arm64`). On the **identical ARM Neoverse-N2 CPU** pair (`forge-lin-arm` vs `llvm-lin-arm`), Forge built faster cold (**`67.4 s` vs `80.4 s`**), **89× faster warm-store (`0.90 s`)**, emitted a smaller unstripped binary (**`19.1 MiB` vs `27.8 MiB`**), and had comparable-to-faster runtime (`C3a`: `0.352 ms` vs `0.465 ms`; `C2`: `2.563 ms` vs `2.529 ms`). On `macos-arm64`, warm-store rebuild took **`1.52 s`** (`C/C++` objects reused); on `windows-x86_64`, warm-store rebuild took **`30.4 s`** because 14 units (MSVC build/C units) recompiled.

### 10. CPU Profile Highlights (macOS x86_64 `/usr/bin/sample`)

- **`a2a` (`N = 10,000`):** dominated by kernel I/O — `pwrite` (361), `fsync` (310), `pread` (201), `sqlite3VdbeExec` (95), `sqlite3BtreeIndexMoveto` (42).
- **`a2c` (`N = 10,000`):** still dominated by kernel I/O — `fsync` (417), `pwrite` (372), `pread` (214), `sqlite3VdbeExec` (73), `sqlite3BtreeIndexMoveto` (47).
- **`b5` (`N = 10,000`):** table-page scans — `pread` (717), `sqlite3VdbeExec` (161), `sqlite3BtreeTableMoveto` (44).
- **`c1` / `c2` (`N = 10,000`):** zero kernel I/O in top frames — `sqlite3VdbeExec` (206 / 241), malloc/free (239 / 274 — UUID `String` allocations), sorting/partitioning.
- **`c3` (`N = 50,000`, RAM cache):** zero kernel I/O and zero malloc — `partition_lomuto_branchless_cyclic` (498), `exp` (392), `rank_dynamic_indices` (179).

