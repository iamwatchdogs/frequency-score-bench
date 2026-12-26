use std::cmp::Ordering;

use chacha20poly1305::{
    Key, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const UPDATE_WEIGHT: f64 = 1.0;
pub const UPDATE_HALF_LIFE_MS: f64 = 7.0 * 24.0 * 3600.0 * 1000.0; // 7 days in ms
pub const LN_2: f64 = std::f64::consts::LN_2;
pub const DECAY_K: f64 = LN_2 / UPDATE_HALF_LIFE_MS;

/// Fixed reference timestamp (2026-12-25T00:00:00Z in epoch ms) for deterministic datasets.
pub const BASE_NOW_MS: i64 = 1_798_156_800_000;
pub const DAY_MS: i64 = 24 * 3600 * 1000;
pub const HOUR_MS: i64 = 3600 * 1000;

/// Exact baseline decaying frequency score:
/// `update_age = max(0, now - updated_at)`
/// `recency = update_weight * exp(-ln(2) * update_age / update_half_life)`
/// `frequency_score = ln(1 + usage_count) + recency`
#[inline]
pub fn frequency_score(usage_count: u64, updated_at_ms: i64, now_ms: i64) -> f64 {
    let update_age_ms = (now_ms - updated_at_ms).max(0) as f64;
    let recency = UPDATE_WEIGHT * (-LN_2 * update_age_ms / UPDATE_HALF_LIFE_MS).exp();
    (usage_count as f64).ln_1p() + recency
}

/// Factored algebraic form using precomputed `now_factor = exp(-DECAY_K * (now_ms - epoch_ms))`
/// and cached `log1p_usage` + `base_recency = exp(DECAY_K * (updated_at_ms - epoch_ms))`.
#[inline]
pub fn frequency_score_factored(
    log1p_usage: f64,
    base_recency: f64,
    updated_at_ms: i64,
    now_ms: i64,
    now_factor: f64,
) -> f64 {
    let recency = if updated_at_ms >= now_ms {
        UPDATE_WEIGHT
    } else {
        UPDATE_WEIGHT * now_factor * base_recency
    };
    log1p_usage + recency
}

/// Deterministic PRNG (SplitMix64) for identical datasets across all OSes/architectures.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn gen_range(&mut self, upper: u64) -> u64 {
        self.next_u64() % upper
    }

    pub fn fill_bytes(&mut self, dst: &mut [u8]) {
        let mut i = 0;
        while i < dst.len() {
            let v = self.next_u64().to_le_bytes();
            let n = (dst.len() - i).min(8);
            dst[i..i + n].copy_from_slice(&v[..n]);
            i += n;
        }
    }

    pub fn gen_uuid_v4(&mut self) -> String {
        let mut b = [0u8; 16];
        self.fill_bytes(&mut b);
        b[6] = (b[6] & 0x0F) | 0x40;
        b[8] = (b[8] & 0x3F) | 0x80;
        Uuid::from_bytes(b).to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i64)]
pub enum ItemKind {
    Note = 0,
    Snippet = 1,
    Secret = 2,
}

impl ItemKind {
    pub fn from_i64(v: i64) -> Self {
        match v {
            0 => Self::Note,
            1 => Self::Snippet,
            _ => Self::Secret,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretField {
    pub label: String,
    pub value: String,
}

/// Encrypted secret payload keeping metadata confidential at rest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretPayload {
    pub title: String,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub pinned: bool,
    pub fields: Vec<SecretField>,
    pub private_notes: Option<String>,
    pub expiry_ms: Option<i64>,
    pub search_private_notes: bool,
    pub search_expiry: bool,
    pub usage_count: u64,
    /// Present only in persisted-score variants (A/B); omitted in dynamic variant (C).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frequency_score: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct SyntheticItem {
    pub id: String,
    pub kind: ItemKind,
    pub title: String,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub tags_json: String,
    pub body: String,
    pub language: Option<String>,
    pub pinned: bool,
    pub usage_count: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub deleted_at_ms: Option<i64>,
    pub secret_payload: Option<SecretPayload>,
}

#[derive(Debug, Clone)]
pub struct RankMeta {
    pub id: String,
    pub pinned: bool,
    pub usage_count: u64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct FactoredRankMeta {
    pub id: String,
    pub pinned: bool,
    pub log1p_usage: f64,
    pub base_recency: f64,
    pub updated_at_ms: i64,
}

impl FactoredRankMeta {
    pub fn from_meta(m: &RankMeta, epoch_ms: i64) -> Self {
        let dt = (m.updated_at_ms - epoch_ms) as f64;
        Self {
            id: m.id.clone(),
            pinned: m.pinned,
            log1p_usage: (m.usage_count as f64).ln_1p(),
            base_recency: (DECAY_K * dt).exp(),
            updated_at_ms: m.updated_at_ms,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScoredItem {
    pub id: String,
    pub pinned: bool,
    pub score: f64,
    pub updated_at_ms: i64,
}

/// Primary sort: `pinned DESC, frequency_score DESC, updated_at DESC, id ASC`.
#[inline]
pub fn cmp_order(
    a_pinned: bool,
    a_score: f64,
    a_updated: i64,
    a_id: &str,
    b_pinned: bool,
    b_score: f64,
    b_updated: i64,
    b_id: &str,
) -> Ordering {
    b_pinned
        .cmp(&a_pinned)
        .then_with(|| b_score.total_cmp(&a_score))
        .then_with(|| b_updated.cmp(&a_updated))
        .then_with(|| a_id.cmp(b_id))
}

#[inline]
pub fn cmp_scored(a: &ScoredItem, b: &ScoredItem) -> Ordering {
    cmp_order(
        a.pinned,
        a.score,
        a.updated_at_ms,
        &a.id,
        b.pinned,
        b.score,
        b.updated_at_ms,
        &b.id,
    )
}

/// XChaCha20-Poly1305 AEAD wrapper with per-item versioned AAD binding.
pub struct VaultCipher {
    cipher: XChaCha20Poly1305,
    nonce_counter: u64,
}

impl std::fmt::Debug for VaultCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultCipher")
            .field("nonce_counter", &self.nonce_counter)
            .finish_non_exhaustive()
    }
}

impl VaultCipher {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let key = Key::from_slice(&seed);
        Self {
            cipher: XChaCha20Poly1305::new(key),
            nonce_counter: 1,
        }
    }

    fn build_aad(item_id: &str, kind: ItemKind) -> Vec<u8> {
        let mut aad = Vec::with_capacity(16 + item_id.len());
        aad.extend_from_slice(b"fsb:v1:");
        aad.push(kind as u8);
        aad.push(b':');
        aad.extend_from_slice(item_id.as_bytes());
        aad
    }

    fn next_nonce(&mut self) -> [u8; 24] {
        let mut rng = Rng::new(self.nonce_counter.wrapping_mul(0xD1B5_4A32_D192_ED03));
        self.nonce_counter += 1;
        let mut n = [0u8; 24];
        n[..8].copy_from_slice(&self.nonce_counter.to_le_bytes());
        rng.fill_bytes(&mut n[8..]);
        n
    }

    pub fn encrypt_secret(
        &mut self,
        item_id: &str,
        payload: &SecretPayload,
    ) -> ([u8; 24], Vec<u8>) {
        let plaintext = serde_json::to_vec(payload).expect("serialize secret payload");
        let nonce_bytes = self.next_nonce();
        let nonce = XNonce::from_slice(&nonce_bytes);
        let aad = Self::build_aad(item_id, ItemKind::Secret);
        let ct = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .expect("xchacha20poly1305 encrypt");
        (nonce_bytes, ct)
    }

    pub fn decrypt_secret(
        &self,
        item_id: &str,
        nonce_bytes: &[u8],
        ciphertext: &[u8],
    ) -> SecretPayload {
        let nonce = XNonce::from_slice(nonce_bytes);
        let aad = Self::build_aad(item_id, ItemKind::Secret);
        let pt = self
            .cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .expect("xchacha20poly1305 decrypt");
        serde_json::from_slice(&pt).expect("deserialize secret payload")
    }
}

pub const TAG_POOL: &[&str] = &[
    "rust", "sqlite", "backend", "infra", "security", "cloud", "db", "cli", "auth", "notes",
    "meeting", "design", "perf", "docker", "k8s", "linux", "macos", "crypto", "api", "ops",
];

const LANGS: &[&str] = &[
    "rust", "python", "sql", "bash", "typescript", "go", "toml", "json", "yaml",
];

const KEYWORDS: &[&str] = &[
    "auth_token", "read_file", "cache_layer", "wal_mode", "index_scan", "query_plan", "retry_loop",
    "rate_limit",
];

/// Generate deterministic dataset: 45% notes, 35% snippets, 20% secrets, ~5% pinned, +5% soft-deleted.
/// When `with_outliers` is true, 2% of notes carry ~100 KiB bodies to trigger SQLite overflow pages.
pub fn generate_dataset(active_count: usize, seed: u64, with_outliers: bool) -> Vec<SyntheticItem> {
    let mut rng = Rng::new(seed);
    let deleted_count = if active_count == 0 {
        0
    } else {
        (active_count / 20).max(1)
    };
    let total = active_count + deleted_count;
    let mut items = Vec::with_capacity(total);

    for i in 0..total {
        let is_deleted = i >= active_count;
        let id = rng.gen_uuid_v4();
        let kind_roll = rng.gen_range(100);
        let kind = if kind_roll < 45 {
            ItemKind::Note
        } else if kind_roll < 80 {
            ItemKind::Snippet
        } else {
            ItemKind::Secret
        };

        let pinned = !is_deleted && rng.gen_range(100) < 5;

        let u_roll = rng.gen_range(100);
        let usage_count = if u_roll < 35 {
            0
        } else if u_roll < 65 {
            1 + rng.gen_range(4)
        } else if u_roll < 90 {
            5 + rng.gen_range(26)
        } else {
            31 + rng.gen_range(470)
        };

        let age_days = if i % 50 == 0 && i > 0 {
            7
        } else {
            rng.gen_range(180)
        };
        let age_ms = if i % 50 == 0 && i > 0 {
            (age_days as i64) * DAY_MS
        } else {
            (age_days as i64) * DAY_MS + (rng.gen_range(DAY_MS as u64) as i64)
        };
        let updated_at_ms = BASE_NOW_MS - age_ms;
        let created_at_ms = updated_at_ms - (rng.gen_range(90) as i64) * DAY_MS;
        let deleted_at_ms = if is_deleted {
            Some(BASE_NOW_MS - (rng.gen_range(25) as i64) * DAY_MS)
        } else {
            None
        };

        let tag_count = 1 + (rng.gen_range(4) as usize);
        let mut tags = Vec::with_capacity(tag_count);
        for _ in 0..tag_count {
            let t = TAG_POOL[rng.gen_range(TAG_POOL.len() as u64) as usize];
            if !tags.iter().any(|x: &String| x == t) {
                tags.push(t.to_string());
            }
        }
        let tags_json = serde_json::to_string(&tags).unwrap();
        let kw = KEYWORDS[rng.gen_range(KEYWORDS.len() as u64) as usize];

        match kind {
            ItemKind::Note => {
                let is_outlier = with_outliers && (i % 50 == 1);
                let body_len = if is_outlier {
                    100_000 + (rng.gen_range(20_000) as usize)
                } else {
                    400 + (rng.gen_range(2000) as usize)
                };
                let body = make_prose(body_len, i, kw);
                items.push(SyntheticItem {
                    id,
                    kind,
                    title: format!("Architecture note #{i}"),
                    description: Some(format!("Summary notes for component {} ({kw})", i % 40)),
                    tags,
                    tags_json,
                    body,
                    language: None,
                    pinned,
                    usage_count,
                    created_at_ms,
                    updated_at_ms,
                    deleted_at_ms,
                    secret_payload: None,
                });
            }
            ItemKind::Snippet => {
                let lang = LANGS[rng.gen_range(LANGS.len() as u64) as usize].to_string();
                let body_len = 200 + (rng.gen_range(1000) as usize);
                let body = make_code(body_len, &lang, i, kw);
                items.push(SyntheticItem {
                    id,
                    kind,
                    title: format!("{lang} helper #{i}"),
                    description: Some(format!("Reusable {lang} snippet for {kw} task {}", i % 30)),
                    tags,
                    tags_json,
                    body,
                    language: Some(lang),
                    pinned,
                    usage_count,
                    created_at_ms,
                    updated_at_ms,
                    deleted_at_ms,
                    secret_payload: None,
                });
            }
            ItemKind::Secret => {
                let field_count = 1 + (rng.gen_range(4) as usize);
                let mut fields = Vec::with_capacity(field_count);
                for f in 0..field_count {
                    fields.push(SecretField {
                        label: if f == 0 {
                            "API key".to_string()
                        } else {
                            format!("Field {f}")
                        },
                        value: format!("sk_synth_{i:06}_{f}_{:016x}", rng.next_u64()),
                    });
                }
                let payload = SecretPayload {
                    title: format!("Service credential #{i}"),
                    description: Some(format!("Production token for service {}", i % 25)),
                    tags: tags.clone(),
                    pinned,
                    fields,
                    private_notes: if i % 3 == 0 {
                        Some(format!("Rotate quarterly. Owner team-{}.", i % 8))
                    } else {
                        None
                    },
                    expiry_ms: if i % 4 == 0 {
                        Some(BASE_NOW_MS + (rng.gen_range(180) as i64) * DAY_MS)
                    } else {
                        None
                    },
                    search_private_notes: i % 5 == 0,
                    search_expiry: i % 6 == 0,
                    usage_count,
                    frequency_score: None,
                };
                items.push(SyntheticItem {
                    id,
                    kind,
                    title: String::new(),
                    description: None,
                    tags: Vec::new(),
                    tags_json: String::new(),
                    body: String::new(),
                    language: None,
                    pinned: false,
                    usage_count: 0,
                    created_at_ms,
                    updated_at_ms,
                    deleted_at_ms,
                    secret_payload: Some(payload),
                });
            }
        }
    }
    items
}

fn make_prose(target_len: usize, seed: usize, kw: &str) -> String {
    const SENTENCE: &str = "Local-first storage uses SQLite WAL mode with deterministic ranking, bounded excerpts, and explicit write boundaries. ";
    let mut s = String::with_capacity(target_len + 96);
    s.push_str(&format!("# Section {seed} ({kw})\n\n"));
    while s.len() < target_len {
        s.push_str(SENTENCE);
    }
    s.truncate(target_len);
    s
}

fn make_code(target_len: usize, lang: &str, seed: usize, kw: &str) -> String {
    let chunk = format!(
        "fn helper_{seed}_{kw}(input: &str) -> usize {{\n    // {lang} snippet body\n    input.bytes().filter(|b| *b != b' ').count()\n}}\n"
    );
    let mut s = String::with_capacity(target_len + chunk.len());
    while s.len() < target_len {
        s.push_str(&chunk);
    }
    s.truncate(target_len);
    s
}
