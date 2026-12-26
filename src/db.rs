use std::collections::HashMap;
use std::path::Path;

use rusqlite::{Connection, OpenFlags, functions::FunctionFlags, params};

use crate::model::{BASE_NOW_MS, ItemKind, SecretPayload, SyntheticItem, VaultCipher, frequency_score};
use crate::profiler::wal_checkpoint_truncate;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaMode {
    PersistedIndexed,
    PersistedUnindexed,
    DynamicCovering,
    DynamicPlain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    Normal,
    Full,
    FullFsync,
}

#[derive(Debug, Clone)]
pub struct DbConfig {
    pub schema: SchemaMode,
    pub sync: SyncMode,
    pub secure_delete: bool,
    pub with_fts_and_tags: bool,
}

#[derive(Debug, Clone)]
pub struct CardRow {
    pub id: String,
    #[allow(dead_code)]
    pub kind: ItemKind,
    #[allow(dead_code)]
    pub title: String,
    #[allow(dead_code)]
    pub description: Option<String>,
    #[allow(dead_code)]
    pub tags_json: String,
    #[allow(dead_code)]
    pub excerpt: String,
    #[allow(dead_code)]
    pub language: Option<String>,
    #[allow(dead_code)]
    pub pinned: bool,
    #[allow(dead_code)]
    pub usage_count: u64,
    #[allow(dead_code)]
    pub updated_at_ms: i64,
}

pub fn apply_pragmas(conn: &Connection, sync: SyncMode, secure_delete: bool) {
    let (sync_sql, fullfsync_sql) = match sync {
        SyncMode::Normal => ("NORMAL", "OFF"),
        SyncMode::Full => ("FULL", "OFF"),
        SyncMode::FullFsync => ("FULL", "ON"),
    };
    let sec_del = if secure_delete { "ON" } else { "OFF" };
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = {sync_sql};
         PRAGMA fullfsync = {fullfsync_sql};
         PRAGMA secure_delete = {sec_del};
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA temp_store = MEMORY;"
    ))
    .expect("apply pragmas");
}

pub fn register_freq_score_fn(conn: &Connection) {
    conn.create_scalar_function(
        "freq_score",
        3,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| {
            let usage: i64 = ctx.get(0)?;
            let updated_at: i64 = ctx.get(1)?;
            let now_ms: i64 = ctx.get(2)?;
            Ok(frequency_score(usage.max(0) as u64, updated_at, now_ms))
        },
    )
    .expect("register freq_score scalar function");
}

pub fn open_db(path: &Path, sync: SyncMode, secure_delete: bool) -> Connection {
    let conn = Connection::open(path).expect("open sqlite db");
    apply_pragmas(&conn, sync, secure_delete);
    register_freq_score_fn(&conn);
    conn
}

pub fn open_db_readonly(path: &Path) -> Connection {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("open sqlite db readonly");
    conn.busy_timeout(std::time::Duration::from_millis(5000))
        .expect("busy timeout");
    register_freq_score_fn(&conn);
    conn
}

pub fn create_and_seed_db(
    path: &Path,
    items: &[SyntheticItem],
    cfg: &DbConfig,
    cipher: &mut VaultCipher,
    initial_now_ms: i64,
) -> Connection {
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    let base = path.to_string_lossy();
    let _ = std::fs::remove_file(format!("{base}-wal"));
    let _ = std::fs::remove_file(format!("{base}-shm"));

    let mut conn = open_db(path, cfg.sync, cfg.secure_delete);

    match cfg.schema {
        SchemaMode::PersistedIndexed | SchemaMode::PersistedUnindexed => {
            conn.execute_batch(
                "CREATE TABLE items (
                    id TEXT PRIMARY KEY NOT NULL,
                    kind INTEGER NOT NULL,
                    title TEXT,
                    description TEXT,
                    tags TEXT,
                    body TEXT,
                    language TEXT,
                    pinned INTEGER,
                    usage_count INTEGER,
                    frequency_score REAL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    deleted_at INTEGER,
                    secret_nonce BLOB,
                    secret_ciphertext BLOB
                );",
            )
            .expect("create persisted table");
        }
        SchemaMode::DynamicCovering | SchemaMode::DynamicPlain => {
            conn.execute_batch(
                "CREATE TABLE items (
                    id TEXT PRIMARY KEY NOT NULL,
                    kind INTEGER NOT NULL,
                    title TEXT,
                    description TEXT,
                    tags TEXT,
                    body TEXT,
                    language TEXT,
                    pinned INTEGER,
                    usage_count INTEGER,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    deleted_at INTEGER,
                    secret_nonce BLOB,
                    secret_ciphertext BLOB
                );",
            )
            .expect("create dynamic table");
        }
    }

    if cfg.with_fts_and_tags {
        conn.execute_batch(
            "CREATE TABLE tags (
                tag_id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE
            );
            CREATE TABLE item_tags (
                item_id TEXT NOT NULL,
                tag_id INTEGER NOT NULL,
                PRIMARY KEY (tag_id, item_id)
            );
            CREATE VIRTUAL TABLE items_fts USING fts5(
                item_id UNINDEXED,
                title,
                description,
                body,
                tokenize='unicode61'
            );",
        )
        .expect("create fts and tags");
    }

    let tx = conn.transaction().expect("seed tx");
    let mut tag_ids: HashMap<String, i64> = HashMap::new();

    match cfg.schema {
        SchemaMode::PersistedIndexed | SchemaMode::PersistedUnindexed => {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO items (
                        id, kind, title, description, tags, body, language,
                        pinned, usage_count, frequency_score,
                        created_at, updated_at, deleted_at, secret_nonce, secret_ciphertext
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                )
                .expect("prepare persisted insert");
            for item in items {
                match item.kind {
                    ItemKind::Secret => {
                        let mut payload = item.secret_payload.clone().expect("secret payload");
                        payload.frequency_score = Some(frequency_score(
                            payload.usage_count,
                            item.updated_at_ms,
                            initial_now_ms,
                        ));
                        let (nonce, ct) = cipher.encrypt_secret(&item.id, &payload);
                        stmt.execute(params![
                            &item.id,
                            item.kind as i64,
                            Option::<String>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            Option::<i64>::None,
                            Option::<i64>::None,
                            Option::<f64>::None,
                            item.created_at_ms,
                            item.updated_at_ms,
                            item.deleted_at_ms,
                            &nonce[..],
                            &ct[..],
                        ])
                        .expect("insert secret");
                    }
                    _ => {
                        let score =
                            frequency_score(item.usage_count, item.updated_at_ms, initial_now_ms);
                        stmt.execute(params![
                            &item.id,
                            item.kind as i64,
                            &item.title,
                            &item.description,
                            &item.tags_json,
                            &item.body,
                            &item.language,
                            i64::from(item.pinned),
                            item.usage_count as i64,
                            score,
                            item.created_at_ms,
                            item.updated_at_ms,
                            item.deleted_at_ms,
                            Option::<Vec<u8>>::None,
                            Option::<Vec<u8>>::None,
                        ])
                        .expect("insert item");
                    }
                }
            }
        }
        SchemaMode::DynamicCovering | SchemaMode::DynamicPlain => {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO items (
                        id, kind, title, description, tags, body, language,
                        pinned, usage_count,
                        created_at, updated_at, deleted_at, secret_nonce, secret_ciphertext
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                )
                .expect("prepare dynamic insert");
            for item in items {
                match item.kind {
                    ItemKind::Secret => {
                        let mut payload = item.secret_payload.clone().expect("secret payload");
                        payload.frequency_score = None;
                        let (nonce, ct) = cipher.encrypt_secret(&item.id, &payload);
                        stmt.execute(params![
                            &item.id,
                            item.kind as i64,
                            Option::<String>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            Option::<i64>::None,
                            Option::<i64>::None,
                            item.created_at_ms,
                            item.updated_at_ms,
                            item.deleted_at_ms,
                            &nonce[..],
                            &ct[..],
                        ])
                        .expect("insert secret");
                    }
                    _ => {
                        stmt.execute(params![
                            &item.id,
                            item.kind as i64,
                            &item.title,
                            &item.description,
                            &item.tags_json,
                            &item.body,
                            &item.language,
                            i64::from(item.pinned),
                            item.usage_count as i64,
                            item.created_at_ms,
                            item.updated_at_ms,
                            item.deleted_at_ms,
                            Option::<Vec<u8>>::None,
                            Option::<Vec<u8>>::None,
                        ])
                        .expect("insert item");
                    }
                }
            }
        }
    }

    if cfg.with_fts_and_tags {
        let mut ins_tag = tx
            .prepare("INSERT OR IGNORE INTO tags (name) VALUES (?1)")
            .expect("ins tag");
        let mut sel_tag = tx
            .prepare("SELECT tag_id FROM tags WHERE name = ?1")
            .expect("sel tag");
        let mut ins_it = tx
            .prepare("INSERT OR IGNORE INTO item_tags (item_id, tag_id) VALUES (?1, ?2)")
            .expect("ins item_tag");
        let mut ins_fts = tx
            .prepare("INSERT INTO items_fts (item_id, title, description, body) VALUES (?1, ?2, ?3, ?4)")
            .expect("ins fts");
        for item in items {
            if item.kind == ItemKind::Secret || item.deleted_at_ms.is_some() {
                continue;
            }
            for tag in &item.tags {
                let tid = if let Some(&id) = tag_ids.get(tag) {
                    id
                } else {
                    ins_tag.execute(params![tag]).expect("exec tag");
                    let id: i64 = sel_tag.query_row(params![tag], |r| r.get(0)).expect("get tid");
                    tag_ids.insert(tag.clone(), id);
                    id
                };
                ins_it.execute(params![&item.id, tid]).expect("exec item_tag");
            }
            ins_fts
                .execute(params![
                    &item.id,
                    &item.title,
                    item.description.as_deref().unwrap_or(""),
                    &item.body
                ])
                .expect("exec fts");
        }
    }

    tx.commit().expect("commit seed");

    match cfg.schema {
        SchemaMode::PersistedIndexed => {
            conn.execute_batch(
                "CREATE INDEX idx_items_home_freq
                 ON items(deleted_at, pinned DESC, frequency_score DESC, updated_at DESC, id ASC);
                 CREATE INDEX idx_items_active_kind
                 ON items(deleted_at, kind);",
            )
            .expect("create persisted index");
        }
        SchemaMode::PersistedUnindexed => {
            conn.execute_batch(
                "CREATE INDEX idx_items_active_kind
                 ON items(deleted_at, kind);",
            )
            .expect("create basic index");
        }
        SchemaMode::DynamicCovering => {
            conn.execute_batch(
                "CREATE INDEX idx_items_rank_meta
                 ON items(deleted_at, kind, pinned, usage_count, updated_at, id);",
            )
            .expect("create covering index");
        }
        SchemaMode::DynamicPlain => {
            conn.execute_batch(
                "CREATE INDEX idx_items_active_kind
                 ON items(deleted_at, kind);",
            )
            .expect("create basic index");
        }
    }

    conn.execute_batch("ANALYZE;").expect("analyze");
    wal_checkpoint_truncate(&conn);
    conn
}

pub fn copy_db(src: &Path, dst: &Path) {
    if dst.exists() {
        let _ = std::fs::remove_file(dst);
    }
    let dst_base = dst.to_string_lossy();
    let _ = std::fs::remove_file(format!("{dst_base}-wal"));
    let _ = std::fs::remove_file(format!("{dst_base}-shm"));
    std::fs::copy(src, dst).expect("copy db file");
}

pub fn explain_query_plan(conn: &Connection, sql: &str) -> Vec<String> {
    let mut stmt = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
        .expect("prepare EQP");
    let rows = stmt
        .query_map([], |r| {
            let id: i64 = r.get(0)?;
            let parent: i64 = r.get(1)?;
            let detail: String = r.get(3)?;
            Ok(format!("[{id}->{parent}] {detail}"))
        })
        .expect("query EQP");
    rows.map(|r| r.expect("eqp row")).collect()
}

#[derive(Debug, Clone)]
pub struct DecryptedSecret {
    pub id: String,
    pub updated_at_ms: i64,
    pub payload: SecretPayload,
}

pub fn load_unlocked_secrets(
    conn: &Connection,
    cipher: &VaultCipher,
) -> HashMap<String, DecryptedSecret> {
    let mut stmt = conn
        .prepare(
            "SELECT id, updated_at, secret_nonce, secret_ciphertext
             FROM items
             WHERE deleted_at IS NULL AND kind = 2",
        )
        .expect("prepare secret load");
    let mut map = HashMap::new();
    let rows = stmt
        .query_map([], |r| {
            let id: String = r.get(0)?;
            let updated_at_ms: i64 = r.get(1)?;
            let nonce: Vec<u8> = r.get(2)?;
            let ct: Vec<u8> = r.get(3)?;
            Ok((id, updated_at_ms, nonce, ct))
        })
        .expect("query secrets");
    for row in rows {
        let (id, updated_at_ms, nonce, ct) = row.expect("secret row");
        let payload = cipher.decrypt_secret(&id, &nonce, &ct);
        map.insert(
            id.clone(),
            DecryptedSecret {
                id,
                updated_at_ms,
                payload,
            },
        );
    }
    map
}

pub fn fetch_page_cards(
    conn: &Connection,
    page_ids: &[String],
    secrets: Option<&HashMap<String, DecryptedSecret>>,
) -> Vec<CardRow> {
    if page_ids.is_empty() {
        return Vec::new();
    }

    let mut plain_ids = Vec::with_capacity(page_ids.len());
    for id in page_ids {
        if let Some(sec_map) = secrets {
            if sec_map.contains_key(id) {
                continue;
            }
        }
        plain_ids.push(id.as_str());
    }

    let mut by_id: HashMap<String, CardRow> = HashMap::with_capacity(page_ids.len());
    if !plain_ids.is_empty() {
        let placeholders = std::iter::repeat_n("?", plain_ids.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT id, kind, title, description, tags, substr(body, 1, 180), language, pinned, usage_count, updated_at
             FROM items
             WHERE id IN ({placeholders})"
        );
        let mut stmt = conn.prepare(&sql).expect("prepare page fetch");
        let params_refs: Vec<&dyn rusqlite::ToSql> =
            plain_ids.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let rows = stmt
            .query_map(params_refs.as_slice(), |r| {
                Ok(CardRow {
                    id: r.get(0)?,
                    kind: ItemKind::from_i64(r.get(1)?),
                    title: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    description: r.get(3)?,
                    tags_json: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    excerpt: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                    language: r.get(6)?,
                    pinned: r.get::<_, Option<i64>>(7)?.unwrap_or(0) != 0,
                    usage_count: r.get::<_, Option<i64>>(8)?.unwrap_or(0) as u64,
                    updated_at_ms: r.get(9)?,
                })
            })
            .expect("query page cards");
        for row in rows {
            let card = row.expect("card row");
            by_id.insert(card.id.clone(), card);
        }
    }

    let mut ordered = Vec::with_capacity(page_ids.len());
    for id in page_ids {
        if let Some(card) = by_id.remove(id) {
            ordered.push(card);
        } else if let Some(sec_map) = secrets {
            if let Some(sec) = sec_map.get(id) {
                ordered.push(CardRow {
                    id: sec.id.clone(),
                    kind: ItemKind::Secret,
                    title: sec.payload.title.clone(),
                    description: sec.payload.description.clone(),
                    tags_json: serde_json::to_string(&sec.payload.tags).unwrap_or_default(),
                    excerpt: "••••••••".to_string(),
                    language: None,
                    pinned: sec.payload.pinned,
                    usage_count: sec.payload.usage_count,
                    updated_at_ms: sec.updated_at_ms,
                });
            }
        }
    }
    ordered
}

pub fn default_cipher() -> VaultCipher {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(13).wrapping_add(7);
    }
    VaultCipher::from_seed(key)
}

#[allow(dead_code)]
pub fn initial_timestamp() -> i64 {
    BASE_NOW_MS
}
