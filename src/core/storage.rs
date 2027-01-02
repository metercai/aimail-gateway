//! SQLite storage layer — connection pool, schema, and CRUD operations.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{params, Connection, OptionalExtension, Transaction};

use tracing::debug;

use crate::core::errors::{AppError, AppResult};
use crate::core::whitelist::{is_whitelisted_wildcard, WhitelistCache};

// Global database handle — set once at startup.

// ── Database Pool ──────────────────────────────────────────────────────

/// Cached domain lookups: `domain -> (fetched_at, record)`.
pub type DomainCacheMap = Arc<RwLock<HashMap<String, (Instant, Option<SystemDomainRecord>)>>>;

/// One membership's workspace-binding witness, as read by pull enforcement.
///
/// `address_workspace_binding` is the sole authority for the workspace witness
/// (`workspace_binding` / holder / state / validity); `aimail_client_addresses`
/// supplies the stable `host_id` that must equal the binding holder and the
/// server-side HostDID that owns the pull group.
#[derive(Debug, Clone)]
pub struct WorkspaceBindingWitness {
    pub address: String,
    pub host_id: String,
    pub workspace_binding: Option<String>,
    pub binding_state: Option<String>,
    pub holder_host_id: Option<String>,
    pub valid_until: Option<String>,
}

/// One AimailClientId's workspace-binding witnesses.
pub type WorkspaceBindingWitnesses = Arc<Vec<WorkspaceBindingWitness>>;

/// Per-AimailClientId workspace-binding witnesses: `(insertion seq, witnesses)`.
///
/// `enforce_workspace_binding` runs on EVERY aggregate pull — SSE connect, every long-poll round
/// and every ack — and the pull loop is the gateway's steady-state traffic. The witness set only
/// changes when a writer touches `address_workspace_binding` or `aimail_client_addresses`
/// (activation / release / rebind / leave), and those writers invalidate the affected group, so a
/// stale witness set can never be served.
///
/// Bounded: a gateway that served many AimailClientIds over its lifetime must not keep growing, so
/// the map is capped and the oldest INSERTION is evicted on overflow. The hot path never takes the
/// write lock (no hit-refresh), so eviction is approximate-LRU; a miss costs one indexed statement.
pub type WorkspaceBindingCacheMap = Arc<RwLock<HashMap<String, (u64, WorkspaceBindingWitnesses)>>>;

/// Upper bound on cached witness sets (see [`WorkspaceBindingCacheMap`]).
pub const WORKSPACE_BINDING_CACHE_MAX: usize = 4096;

/// Thread-safe, cloneable database handle backed by an `r2d2_sqlite` connection pool.
#[derive(Clone)]
pub struct Database {
    pool: Pool<SqliteConnectionManager>,
    pub whitelist_cache: Arc<WhitelistCache>,
    /// Domain lookup cache.
    pub domain_cache: DomainCacheMap,
    /// Workspace-binding witnesses per AimailClientId (see [`WorkspaceBindingCacheMap`]).
    pub workspace_binding_cache: WorkspaceBindingCacheMap,
    /// Monotonic insertion counter for the approximate-LRU eviction of the witness cache.
    workspace_binding_cache_seq: Arc<AtomicU64>,
    /// Invalidation generation: a cache miss must not store a result read before a
    /// concurrent writer invalidated the group (stale-cache race guard).
    workspace_binding_cache_generation: Arc<AtomicU64>,
}

/// Fail closed when encryption is requested but the binary has no SQLCipher.
///
/// `PRAGMA key` is silently ignored by a plain SQLite build: the database would be
/// written in PLAINTEXT while the operator believes it is encrypted (proven
/// 2026-10-30 on the `bundled` build: header "SQLite format 3", readable with no key).
/// `PRAGMA cipher_version` returns a row only when the SQLCipher codec is compiled in.
fn ensure_cipher_support(conn: &Connection) -> AppResult<()> {
    let ver: Option<String> = conn
        .query_row("PRAGMA cipher_version;", [], |r| r.get(0))
        .ok();
    match ver.as_deref().map(str::trim) {
        Some(v) if !v.is_empty() => Ok(()),
        _ => Err(AppError::Config(
            "storage.encryption = true requires a SQLCipher build, but this binary has none \
             (PRAGMA key would be ignored and the database would be stored in PLAINTEXT). \
             Rebuild with the `sqlcipher` feature, or set storage.encryption = false."
                .to_string(),
        )),
    }
}

/// Restrict the database (and its WAL sidecars) to owner read/write.
///
/// The open path already chmods an EXISTING file; a freshly created database kept the
/// umask default (observed 0644 on first start), so apply it once after creation too.
fn lock_down_db_permissions(db_path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut targets = vec![db_path.to_path_buf()];
        for suffix in ["-wal", "-shm"] {
            targets.push(std::path::PathBuf::from(format!(
                "{}{}",
                db_path.display(),
                suffix
            )));
        }
        for p in targets {
            if let Ok(meta) = std::fs::metadata(&p) {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = std::fs::set_permissions(&p, perms);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = db_path;
}

impl Database {
    pub fn open<P: AsRef<Path>>(
        path: P,
        pool_size: u32,
        encryption_key: Option<&str>,
    ) -> AppResult<Self> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent() {
            // Only a directory we create ourselves is safe to lock down to 0700 —
            // an operator-supplied mount may be shared with other services.
            // (cfg-gated: on Windows nothing below reads it, and -D warnings would fire.)
            #[cfg(unix)]
            let existed = parent.exists();
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            if !existed {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }

        // Set restrictive file permissions (owner read/write only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if path_ref.exists() {
                let mut perms = std::fs::metadata(path_ref)?.permissions();
                perms.set_mode(0o600);
                std::fs::set_permissions(path_ref, perms)?;
            }
        }

        // Write-lock wait applied to *every* pooled connection; mirrors the
        // startup `PRAGMA busy_timeout` below. SQLite's default is 0 (fail
        // immediately with SQLITE_BUSY), which is what made concurrent writes
        // surface as 500 "database is locked".
        const BUSY_TIMEOUT_MS: i64 = 5000;

        let manager = SqliteConnectionManager::file(path_ref);

        // Every pooled connection must carry the same pragmas. r2d2 opens
        // connections lazily and the startup pragmas below (`journal_mode`,
        // `busy_timeout`) only ever ran on the single connection used during
        // init — a pooled connection created later kept SQLite's default
        // `busy_timeout = 0`, so the moment it met a concurrent writer
        // (scheduler first-delivery claim / mark-completed, retry inspection)
        // the write failed immediately with SQLITE_BUSY, surfacing as a 500
        // `{"error":"DB error","detail":"internal error: database is locked"}`
        // on write endpoints. Reproduced deterministically by
        // an e2e renewal scenario (2026-09-21); `WAL` itself
        // is a persistent database property, so only `busy_timeout` needs to be
        // (re)applied per connection.
        let manager = if let Some(key) = encryption_key {
            // Escape single quotes in the key to prevent SQL injection.
            // Key is derived via HMAC-SHA256 (hex-encoded), so quotes are
            // extremely unlikely, but defense-in-depth is appropriate here.
            let safe_key = key.replace('\'', "''");
            let key_owned = safe_key;
            manager.with_init(move |conn| {
                conn.execute_batch(&format!("PRAGMA key = '{}';", key_owned))?;
                conn.execute_batch(&format!("PRAGMA busy_timeout = {};", BUSY_TIMEOUT_MS))?;
                Ok(())
            })
        } else {
            manager.with_init(|conn| {
                conn.execute_batch(&format!("PRAGMA busy_timeout = {};", BUSY_TIMEOUT_MS))?;
                Ok(())
            })
        };

        let pool = r2d2::Pool::builder()
            .max_size(pool_size)
            .build(manager)
            .map_err(|e| AppError::Internal(format!("Failed to create connection pool: {}", e)))?;

        {
            let conn = pool.get().map_err(|e| {
                AppError::Internal(format!("Failed to get connection from pool: {}", e))
            })?;

            // Fail closed before touching the schema: a build without SQLCipher would
            // ignore `PRAGMA key` and store the database in PLAINTEXT.
            if encryption_key.is_some() {
                ensure_cipher_support(&conn)?;
            }

            // Auto-detect unencrypted DB and rekey in-place.
            if let Some(enc_key) = encryption_key {
                if let Err(e) = init_connection(&conn) {
                    if format!("{}", e).contains("file is not a database") {
                        tracing::warn!(
                            "DB appears unencrypted — migrating to encrypted (one-time). \
                             This happens on the first encrypted start after the ServiceID root is available."
                        );
                        drop(conn);
                        drop(pool);
                        migrate_to_encrypted(path_ref, enc_key)?;
                        let manager2 = SqliteConnectionManager::file(path_ref);
                        let key2 = enc_key.to_string();
                        let manager2 = manager2.with_init(move |conn| {
                            conn.execute_batch(&format!("PRAGMA key = '{}';", key2))?;
                            Ok(())
                        });
                        let pool2 = r2d2::Pool::builder()
                            .max_size(pool_size)
                            .build(manager2)
                            .map_err(|e| {
                                AppError::Internal(format!(
                                    "Failed to create connection pool after rekey: {}",
                                    e
                                ))
                            })?;
                        let conn2 = pool2.get().map_err(|e| {
                            AppError::Internal(format!(
                                "Failed to get connection after rekey: {}",
                                e
                            ))
                        })?;
                        init_connection(&conn2)?;
                        lock_down_db_permissions(path_ref);
                        return Ok(Self {
                            pool: pool2,
                            whitelist_cache: Arc::new(WhitelistCache::new()),
                            domain_cache: Arc::new(RwLock::new(HashMap::new())),
                            workspace_binding_cache: Arc::new(RwLock::new(HashMap::new())),
                            workspace_binding_cache_seq: Arc::new(AtomicU64::new(0)),
                            workspace_binding_cache_generation: Arc::new(AtomicU64::new(0)),
                        });
                    }
                    return Err(e);
                }
            } else {
                init_connection(&conn)?;
            }
        }

        lock_down_db_permissions(path_ref);
        Ok(Self {
            pool,
            whitelist_cache: Arc::new(WhitelistCache::new()),
            domain_cache: Arc::new(RwLock::new(HashMap::new())),
            workspace_binding_cache: Arc::new(RwLock::new(HashMap::new())),
            workspace_binding_cache_seq: Arc::new(AtomicU64::new(0)),
            workspace_binding_cache_generation: Arc::new(AtomicU64::new(0)),
        })
    }

    pub async fn call<F, R>(&self, f: F) -> AppResult<R>
    where
        F: FnOnce(&Connection) -> AppResult<R> + Send + 'static,
        R: Send + 'static,
    {
        let pool = self.pool.clone();
        tokio::task::spawn_blocking(move || {
            let conn = pool.get().map_err(|e| {
                tracing::error!(operation="pool_connection_error", error = %e, "Pool connection error");
                AppError::Internal(format!("Pool error: {}", e))
            })?;
            f(&conn)
        })
        .await
        .map_err(|e| {
            tracing::error!(operation="blocking_task_join_error", error = %e, "Blocking task join error");
            AppError::Internal(format!("Blocking task failed: {}", e))
        })?
    }

    /// Execute a closure inside a SQLite transaction.
    /// Automatically commits on success, rolls back on error.
    pub async fn call_tx<F, R>(&self, f: F) -> AppResult<R>
    where
        F: FnOnce(&Transaction<'_>) -> AppResult<R> + Send + 'static,
        R: Send + 'static,
    {
        let pool = self.pool.clone();
        tokio::task::spawn_blocking(move || {
            let mut conn = pool.get().map_err(|e| {
                tracing::error!(operation="pool_connection_error", error = %e, "Pool connection error");
                AppError::Internal(format!("Pool error: {}", e))
            })?;
            // BEGIN IMMEDIATE: every `call_tx` body is a read-then-write
            // transaction (see the address-activation path). With the default
            // DEFERRED behaviour the first SELECT pins a WAL snapshot; if any
            // other connection commits before this tx writes, SQLite refuses the
            // write with SQLITE_BUSY ("database is locked") — a stale-snapshot
            // condition `busy_timeout` cannot wait out, since only replaying the
            // transaction can succeed. Acquiring the write lock up front makes
            // the per-connection busy_timeout (5s) actually apply and removes
            // the read-then-upgrade failure (2026-09-21; reproduced by
            // a renewal scenario under scheduler writes, 2026-09-21).
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| {
                    AppError::Internal(format!("Transaction begin failed: {}", e))
                })?;
            let result = f(&tx)?;
            tx.commit().map_err(|e| {
                AppError::Internal(format!("Transaction commit failed: {}", e))
            })?;
            Ok(result)
        })
        .await
        .map_err(|e| {
            tracing::error!(operation="blocking_task_join_error", error = %e, "Blocking task join error");
            AppError::Internal(format!("Blocking task failed: {}", e))
        })?
    }
}

fn init_connection(conn: &Connection) -> AppResult<()> {
    conn.execute_batch("PRAGMA journal_mode = WAL;")?;
    conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    // Frozen 04 §8.1: schema v2 is fresh-only. Check the version BEFORE any DDL so a v1
    // database is rejected without ALTER/backfill or mixed-mode mutation.
    check_schema_version(conn)?;
    // Existing v2 databases must have the complete fresh schema before any DDL runs. A fresh
    // empty database has no application tables yet and is created below.
    let has_application_tables: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='address_workspace_binding'",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);
    if has_application_tables > 0 {
        verify_v2_required_schema(conn)?;
    }
    run_migrations(conn)?;
    verify_v2_required_schema(conn)?;
    Ok(())
}

/// Encrypt a plaintext database with SQLCipher.
/// Encrypt an existing plaintext database in place (one-time, opt-in via
/// `storage.encryption = true`; the key is derived from the ServiceID).
///
/// `PRAGMA rekey` cannot turn a plaintext database into an encrypted one — it only
/// changes the key of a database that is already encrypted (SQLCipher 4 returns
/// "file is not a database"; this was the reason the old implementation never worked).
/// The supported direction is `sqlcipher_export`: attach an encrypted target, copy every
/// table into it, then swap the files.
fn migrate_to_encrypted(path: &Path, key: &str) -> AppResult<()> {
    let tmp = path.with_extension("enc-tmp");
    let wal = std::path::PathBuf::from(format!("{}-wal", path.display()));
    let shm = std::path::PathBuf::from(format!("{}-shm", path.display()));
    let _ = std::fs::remove_file(&tmp);

    {
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA key = '';")?; // explicit plaintext mode
                                                 // Fold any WAL content into the main file before copying it out.
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        let safe_key = key.replace('\'', "''");
        let sql = format!(
            "ATTACH DATABASE '{tmp}' AS encrypted KEY '{safe_key}';\n\
             SELECT sqlcipher_export('encrypted');\n\
             DETACH DATABASE encrypted;",
            tmp = tmp.display()
        );
        conn.execute_batch(&sql)?;
    }

    // Keep the plaintext original next to the new file (operator can delete it once
    // they verified the encrypted database opens) and drop stale WAL sidecars.
    let backup = path.with_extension("plaintext-bak");
    let _ = std::fs::remove_file(&backup);
    std::fs::rename(path, &backup)?;
    std::fs::rename(&tmp, path)?;
    let _ = std::fs::remove_file(&wal);
    let _ = std::fs::remove_file(&shm);
    tracing::info!(
        operation = "db_encrypted",
        backup = %backup.display(),
        "Database migrated to SQLCipher (plaintext original kept as .plaintext-bak)"
    );
    Ok(())
}

const SCHEMA_VERSION: i64 = 2;

/// Retention window (days) for `delivered` pending_deliveries rows, kept as an
/// audit trail before purge.
const DELIVERED_AUDIT_RETENTION_DAYS: i64 = 7;

fn check_schema_version(conn: &Connection) -> AppResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _schema_version (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL);",
    )?;
    let current: i64 = conn
        .query_row(
            "SELECT COALESCE((SELECT version FROM _schema_version WHERE id=1), 0)",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);
    if current == 0 {
        conn.execute(
            "INSERT INTO _schema_version (id, version) VALUES (1, ?1)",
            params![SCHEMA_VERSION],
        )?;
        tracing::info!(
            operation = "schema_init",
            version = SCHEMA_VERSION,
            "Database schema initialized"
        );
    } else if current != SCHEMA_VERSION {
        return Err(crate::core::errors::AppError::Config(format!(
            "Database schema version mismatch: DB has v{}, program expects v{}. Please migrate or reset the database.",
            current, SCHEMA_VERSION
        )));
    }
    Ok(())
}

/// Fail closed if a v2 database is missing a required frozen-04 table/column. This is
/// deliberately a shape check only: there is no migration/backfill and no mixed legacy mode.
fn verify_v2_required_schema(conn: &Connection) -> AppResult<()> {
    const REQUIRED_TABLES: &[&str] = &[
        "host_retirements",
        "host_cleanup_jobs",
        "host_cleanup_actions",
        "host_retirement_audit",
        "client_host_bindings",
        "host_sessions",
        "host_session_nonces",
        "host_proof_nonces",
        "email_binding_references",
        "mailbox_reset_events",
    ];
    for table in REQUIRED_TABLES {
        let present: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                params![table],
                |row| row.get(0),
            )
            .unwrap_or(0);
        if present == 0 {
            return Err(crate::core::errors::AppError::Config(format!(
                "Database schema v2 is missing required table `{table}`; rebuild the pre-release database"
            )));
        }
    }
    let required_columns: &[(&str, &[&str])] = &[
        (
            "address_workspace_binding",
            &[
                "owner_host_id",
                "quarantine_owner_host_id",
                "mailbox_generation",
                "mailbox_state",
                "mailbox_reset_required",
            ],
        ),
        (
            "aimail_client_addresses",
            &[
                "owner_host_id",
                "mailbox_generation",
                "client_host_binding_id",
            ],
        ),
        ("address_host_bindings", &["owner_host_id", "binding_kind"]),
        (
            "external_address_bindings",
            &[
                "binding_id",
                "email_address",
                "version",
                "owner_host_id",
                "email_binding_anchor_id",
                "email_binding_vc_json",
                "revoked_at",
                "revoked_reason",
            ],
        ),
        (
            "external_binding_applications",
            &["owner_host_id", "cancel_reason"],
        ),
        (
            "pending_deliveries",
            &[
                "owner_host_id",
                "mailbox_generation",
                "cancelled_at",
                "cancel_reason",
            ],
        ),
        (
            "emails",
            &[
                "owner_host_id",
                "mailbox_generation",
                "cancelled_at",
                "cancel_reason",
            ],
        ),
        (
            "api_keys",
            &["owner_host_id", "client_host_binding_id", "revoked_at"],
        ),
        ("did_bindings", &["owner_host_id", "binding_kind"]),
        ("agent_state", &["owner_host_id", "mailbox_generation"]),
        ("whitelists", &["owner_host_id", "mailbox_generation"]),
        (
            "attachment_permissions",
            &["owner_host_id", "mailbox_generation"],
        ),
        ("attachments_meta", &["owner_host_id", "mailbox_generation"]),
        (
            "activation_codes",
            &["owner_host_id", "mailbox_generation", "revoked_at"],
        ),
        ("aimail_client_transfers", &["owner_host_id"]),
        ("aimail_client_leaves", &["owner_host_id"]),
        ("aimail_client_rebinds", &["owner_host_id"]),
        (
            "host_retirements",
            &[
                "host_id",
                "retirement_id",
                "retired_at",
                "hia_id",
                "hia_state",
                "attestation_state",
                "attestation_json",
                "retirement_state_version",
                "retirement_audit_id",
                "fence_state_version",
                "fence_audit_id",
                "host_key_binding_hash",
                "first_fenced_at",
                "updated_at",
            ],
        ),
        (
            "host_cleanup_jobs",
            &[
                "host_id",
                "state",
                "phase",
                "attempts",
                "next_attempt_at",
                "lease_owner",
                "lease_expires_at",
                "last_error_code",
                "last_error_detail",
                "mailbox_reset_required",
                "created_at",
                "updated_at",
                "completed_at",
            ],
        ),
        (
            "host_cleanup_actions",
            &[
                "action_key",
                "host_id",
                "kind",
                "target",
                "state",
                "attempts",
                "last_error_code",
                "updated_at",
            ],
        ),
        (
            "host_retirement_audit",
            &[
                "id",
                "host_id",
                "event",
                "actor_kind",
                "actor",
                "detail_json",
                "created_at",
            ],
        ),
        (
            "client_host_bindings",
            &[
                "binding_id",
                "profile",
                "gateway_service_id",
                "issuer",
                "client_did",
                "owner_host_id",
                "host_key_binding_hash",
                "hia_id",
                "purpose",
                "scopes_json",
                "nonce",
                "issued_at",
                "valid_from",
                "valid_until",
                "state",
                "revoked_at",
                "revocation_reason",
                "object_json",
                "signature",
            ],
        ),
        (
            "host_sessions",
            &[
                "session_id",
                "profile",
                "gateway_service_id",
                "issuer",
                "subject_did",
                "owner_host_id",
                "client_host_binding_id",
                "host_key_binding_hash",
                "hia_id",
                "scopes_json",
                "parent_session_id",
                "nonce",
                "issued_at",
                "expires_at",
                "state",
                "revoked_at",
                "revocation_reason",
                "object_json",
                "signature",
            ],
        ),
        (
            "host_session_nonces",
            &["subject_did", "nonce", "expires_at"],
        ),
        (
            "host_proof_nonces",
            &["host_id", "nonce", "purpose", "expires_at"],
        ),
        (
            "email_binding_references",
            &[
                "anchor_id",
                "address",
                "owner_host_id",
                "binding_kind",
                "state",
            ],
        ),
        (
            "mailbox_reset_events",
            &[
                "id",
                "address",
                "old_generation",
                "new_generation",
                "old_owner_host_id",
                "new_owner_host_id",
                "actor",
                "reason",
                "created_at",
            ],
        ),
    ];
    for (table, columns) in required_columns {
        for column in *columns {
            let present: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name=?2",
                    params![table, column],
                    |row| row.get(0),
                )
                .unwrap_or(0);
            if present == 0 {
                return Err(crate::core::errors::AppError::Config(format!(
                    "Database schema v2 is missing required column `{table}.{column}`; rebuild the pre-release database"
                )));
            }
        }
    }
    // Frozen ownership constraints: Profile external bindings are always owner-bound. The
    // membership row for a Profile-owned workspace is likewise never allowed to lose its owner.
    let owner_not_null: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('external_address_bindings')
             WHERE name='owner_host_id' AND \"notnull\"=1",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);
    if owner_not_null != 1 {
        return Err(crate::core::errors::AppError::Config(
            "Database schema v2 requires external_address_bindings.owner_host_id NOT NULL".into(),
        ));
    }
    for trigger in [
        "trg_member_profile_owner_ins",
        "trg_member_profile_owner_upd",
    ] {
        let present: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name=?1",
                params![trigger],
                |row| row.get(0),
            )
            .unwrap_or(0);
        if present == 0 {
            return Err(crate::core::errors::AppError::Config(format!(
                "Database schema v2 is missing required Profile ownership trigger `{trigger}`; rebuild the pre-release database"
            )));
        }
    }
    let index_present: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_external_address_bindings_one_current'",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);
    if index_present == 0 {
        return Err(crate::core::errors::AppError::Config(
            "Database schema v2 is missing the single-active external binding index".into(),
        ));
    }
    // Durable row invariants. A v2 database with owner-bound workspace/audit state but a
    // different/missing owner or generation is corrupt and must fail closed on open.
    let invariant_checks: &[(&str, &str)] = &[
        (
            "external address binding without owner",
            "SELECT COUNT(*) FROM external_address_bindings WHERE owner_host_id IS NULL OR trim(owner_host_id)=''",
        ),
        (
            "Profile mailbox generation/owner mismatch",
            "SELECT COUNT(*) FROM aimail_client_addresses a
             JOIN address_workspace_binding b ON b.email_address=lower(a.address)
             WHERE b.owner_host_id IS NOT NULL
               AND (a.owner_host_id IS NULL OR a.owner_host_id<>b.owner_host_id
                    OR a.mailbox_generation<>b.mailbox_generation)",
        ),
        (
            "quarantined mailbox must have NULL current owner and a pending-reset old owner",
            "SELECT COUNT(*) FROM address_workspace_binding
             WHERE mailbox_state='quarantined'
               AND (owner_host_id IS NOT NULL OR quarantine_owner_host_id IS NULL
                    OR mailbox_reset_required <> 1)",
        ),
        (
            "cleanup job without retirement fence",
            "SELECT COUNT(*) FROM host_cleanup_jobs j
             LEFT JOIN host_retirements h ON h.host_id=j.host_id WHERE h.host_id IS NULL",
        ),
        (
            "Profile session with missing owner",
            "SELECT COUNT(*) FROM host_sessions WHERE owner_host_id IS NULL OR trim(owner_host_id)=''",
        ),
        (
            "Profile client binding with missing owner",
            "SELECT COUNT(*) FROM client_host_bindings WHERE owner_host_id IS NULL OR trim(owner_host_id)=''",
        ),
    ];
    for (label, sql) in invariant_checks {
        let count: i64 = conn.query_row(sql, [], |row| row.get(0)).unwrap_or(0);
        if count != 0 {
            return Err(crate::core::errors::AppError::Config(format!(
                "Database schema v2 row invariant violated ({label}: {count} rows)"
            )));
        }
    }
    Ok(())
}

fn run_migrations(conn: &Connection) -> AppResult<()> {
    conn.execute_batch(
        "

        CREATE TABLE IF NOT EXISTS system_domains (
            id             TEXT PRIMARY KEY,
            system_id      TEXT NOT NULL,
            domain_addr    TEXT NOT NULL UNIQUE,
            webhook_url    TEXT,
            webhook_secret TEXT,
            is_active      INTEGER NOT NULL DEFAULT 1,
            created_at     TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at     TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_system_domains_system ON system_domains(system_id);

        INSERT OR IGNORE INTO system_domains (id, system_id, domain_addr) VALUES ('dom_admin', 'admin', 'admin.relay');

        CREATE TABLE IF NOT EXISTS domain_addr_meta (
            email_address   TEXT PRIMARY KEY,
            system_id       TEXT NOT NULL,
            manager_address TEXT NOT NULL DEFAULT '',
            agent_signature TEXT NOT NULL DEFAULT '',
            agent_persona   TEXT NOT NULL DEFAULT '',
            is_active       INTEGER NOT NULL DEFAULT 1,
            created_at      TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at      TEXT NOT NULL DEFAULT (datetime('now')),
            expires_at      TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_domain_addr_meta_system ON domain_addr_meta(system_id);

        -- AddressWorkspaceBinding: the authoritative address ↔ workspace/Host mapping. The
        -- workspace path never reaches the gateway; clients send the
        -- AddressWorkspaceBinding-v1 digest that includes lower(email), the stable ClientHostID and
        -- the canonical local workspace path. HostDID rotation does not change this digest.
        CREATE TABLE IF NOT EXISTS address_workspace_binding (
            email_address      TEXT PRIMARY KEY,
            system_id          TEXT NOT NULL,
            holder_host_id     TEXT NOT NULL,
            workspace_binding  TEXT NOT NULL,
            mapping_version    INTEGER NOT NULL CHECK (mapping_version >= 1),
            state              TEXT NOT NULL CHECK (state IN ('active', 'unbound')),
            valid_until        TEXT,
            welcome_state      TEXT NOT NULL DEFAULT 'none'
                               CHECK (welcome_state IN ('none', 'pending', 'sending', 'sent', 'cancelled')),
            welcome_at         TEXT,
            created_at         TEXT NOT NULL,
            updated_at         TEXT NOT NULL,
            unbound_at         TEXT,
            -- First-pull readiness for the automatic welcome (approved fallback):
            -- set only after a successful pull/stream/ack with the matching active
            -- workspace-binding claim; automatic delivery waits for this flag.
            welcome_ready      INTEGER NOT NULL DEFAULT 0 CHECK (welcome_ready IN (0, 1)),
            -- Lease for a claimed `sending` welcome, so a crash/restart can reclaim it.
            welcome_lease_until TEXT,
            -- Frozen 04 §8.3 owner/generation mailbox model. owner_host_id is NULL for
            -- legacy ownerless service accounts and after §4.2 quarantine; the retired Host
            -- that must complete cleanup before reset is recorded separately.
            owner_host_id       TEXT,
            quarantine_owner_host_id TEXT,
            mailbox_generation  INTEGER NOT NULL DEFAULT 1 CHECK (mailbox_generation >= 1),
            mailbox_state       TEXT NOT NULL DEFAULT 'active'
                                CHECK (mailbox_state IN ('unassigned','active','quarantined')),
            mailbox_reset_required INTEGER NOT NULL DEFAULT 0
                                CHECK (mailbox_reset_required IN (0,1))
        );
        CREATE INDEX IF NOT EXISTS idx_address_workspace_binding_holder
            ON address_workspace_binding(holder_host_id);
        CREATE INDEX IF NOT EXISTS idx_address_workspace_binding_welcome
            ON address_workspace_binding(state, welcome_state);
        -- Address HostBinding authority state. The signed PrincipalHostBinding is held by the Host;
        -- the authority tracks active/revoked claims by immutable claims hash for currentness and
        -- lifecycle. The binding hash is never revived once revoked.
        CREATE TABLE IF NOT EXISTS address_host_bindings (
            binding_hash    TEXT PRIMARY KEY,
            email_address   TEXT NOT NULL,
            host_id         TEXT NOT NULL,
            issuer_did      TEXT NOT NULL,
            claims_json     TEXT NOT NULL,
            valid_until     INTEGER,
            state           TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
            created_at      TEXT NOT NULL,
            updated_at      TEXT NOT NULL,
            revoked_at      TEXT,
            owner_host_id   TEXT,
            binding_kind    TEXT NOT NULL DEFAULT 'gateway_internal'
                            CHECK (binding_kind IN ('external_address','gateway_internal'))
        );
        CREATE INDEX IF NOT EXISTS idx_address_host_bindings_email_state
            ON address_host_bindings(email_address, state);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_address_host_bindings_one_active
            ON address_host_bindings(email_address) WHERE state = 'active';
        -- Phase 1 external-address binding: short-lived public applications and the
        -- address authority's record of the external Host/address binding. The
        -- AddressHostBinding itself is stored in address_host_bindings; this table
        -- adds the Host/address key facts that internal workspace bindings do not
        -- carry. No AIMail workspace row and no activation code are created here.
        CREATE TABLE IF NOT EXISTS external_binding_applications (
            application_id                    TEXT PRIMARY KEY,
            email_address                     TEXT NOT NULL,
            name                              TEXT NOT NULL,
            operation                         TEXT NOT NULL CHECK (operation IN ('bind', 'renew')),
            state                             TEXT NOT NULL,
            challenge                         TEXT,
            created_at                        INTEGER NOT NULL,
            expires_at                        INTEGER NOT NULL,
            host_confirmed_at                 INTEGER,
            host_id                           TEXT,
            host_key_binding_hash             TEXT,
            header_secret_hash                TEXT,
            header_secret_expires_at          INTEGER,
            address_host_binding_claims_json  TEXT,
            mail_sent_at                      INTEGER,
            completed_at                      INTEGER,
            updated_at                        INTEGER NOT NULL,
            owner_host_id                     TEXT,
            cancel_reason                     TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_external_binding_applications_email
            ON external_binding_applications(email_address);
        CREATE TABLE IF NOT EXISTS external_address_bindings (
            binding_id                TEXT PRIMARY KEY,
            email_address             TEXT NOT NULL,
            version                   INTEGER NOT NULL CHECK (version >= 1),
            name                      TEXT NOT NULL,
            host_id                   TEXT NOT NULL,
            host_key_binding_hash     TEXT NOT NULL,
            mail_signing_did          TEXT NOT NULL,
            key_agreement_public_key  TEXT NOT NULL,
            address_host_binding_hash TEXT NOT NULL,
            email_binding_anchor_id   TEXT NOT NULL,
            email_binding_vc_json     TEXT,
            valid_from                INTEGER NOT NULL,
            valid_until               INTEGER NOT NULL,
            state                     TEXT NOT NULL CHECK (state IN ('active', 'unbound', 'revoked')),
            created_at                INTEGER NOT NULL,
            updated_at                INTEGER NOT NULL,
            unbound_at                INTEGER,
            owner_host_id             TEXT NOT NULL,
            revoked_at                INTEGER,
            revoked_reason            TEXT,
            UNIQUE(email_address, version)
        );
        CREATE INDEX IF NOT EXISTS idx_external_address_bindings_host
            ON external_address_bindings(email_address, state);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_external_address_bindings_one_current
            ON external_address_bindings(email_address) WHERE state = 'active';
        CREATE INDEX IF NOT EXISTS idx_external_address_bindings_owner
            ON external_address_bindings(owner_host_id, state);
        -- The pre-v2 address↔anchor table is no longer part of the protocol. Drop it on open
        -- (direct switch; no data migration and no compatibility read path).
        DROP TABLE IF EXISTS address_anchor;

        -- Two-phase manager changes: the old manager requests, the new manager confirms with a
        -- one-time token mailed to them. Only the token hash is stored.
        CREATE TABLE IF NOT EXISTS manager_transfers (
            id          TEXT PRIMARY KEY,
            system_id   TEXT NOT NULL,
            address     TEXT NOT NULL,
            old_manager TEXT NOT NULL,
            new_manager TEXT NOT NULL,
            token_hash  TEXT NOT NULL,
            state       TEXT NOT NULL
                        CHECK (state IN ('pending', 'confirmed', 'cancelled', 'expired')),
            expires_at  TEXT NOT NULL,
            created_at  TEXT NOT NULL,
            resolved_at TEXT
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_manager_transfers_one_pending
            ON manager_transfers(address) WHERE state = 'pending';
        CREATE INDEX IF NOT EXISTS idx_manager_transfers_address
            ON manager_transfers(address, created_at);
        -- Durable audit trail for the platform-only manager recovery entry point.
        CREATE TABLE IF NOT EXISTS manager_recoveries (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            email_address TEXT NOT NULL,
            system_id     TEXT NOT NULL,
            old_manager   TEXT NOT NULL,
            new_manager   TEXT NOT NULL,
            actor         TEXT NOT NULL,
            reason        TEXT NOT NULL,
            created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
        );
        CREATE INDEX IF NOT EXISTS idx_manager_recoveries_address
            ON manager_recoveries(email_address, id);

        -- M2 DID binding and anchor tables. These are the DID facts and are deliberately named
        -- `did_*` so they never share a column or a log line with workspace bindings.
        CREATE TABLE IF NOT EXISTS did_bindings (
            did        TEXT NOT NULL,
            address    TEXT NOT NULL,
            purpose    TEXT NOT NULL DEFAULT 'mail-signing',
            anchor_id  TEXT NOT NULL,
            is_primary INTEGER NOT NULL DEFAULT 1,
            active     INTEGER NOT NULL DEFAULT 1,
            revoked_at TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            owner_host_id TEXT,
            binding_kind TEXT NOT NULL DEFAULT 'gateway_service'
                         CHECK (binding_kind IN ('external_address','internal_client','gateway_service')),
            PRIMARY KEY (did, address)
        );
        DROP TABLE IF EXISTS did_anchors;
        CREATE TABLE IF NOT EXISTS domain_control_events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            domain      TEXT NOT NULL,
            event       TEXT NOT NULL,
            anchor_id   TEXT,
            detail      TEXT,
            created_at  TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_domain_control_events_domain
            ON domain_control_events(domain, id);
        CREATE TABLE IF NOT EXISTS domain_control_anchors (
            domain          TEXT PRIMARY KEY,
            anchor_id       TEXT NOT NULL,
            txt_name        TEXT NOT NULL,
            txt_value       TEXT NOT NULL,
            state           TEXT NOT NULL DEFAULT 'pending',
            verified_at     TEXT,
            last_checked_at TEXT,
            last_error      TEXT,
            valid_until     INTEGER,
            created_at      TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS did_nonces (
            did        TEXT NOT NULL,
            nonce      TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            PRIMARY KEY (did, nonce)
        );

        CREATE TABLE IF NOT EXISTS whitelists (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            system_id  TEXT NOT NULL,
            domain_addr TEXT NOT NULL,
            direction  TEXT NOT NULL DEFAULT 'all' CHECK(direction IN ('from','to','all')),
            value      TEXT NOT NULL,
            description TEXT,
            is_active  INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            category   TEXT NOT NULL DEFAULT 'system',
            api_key_id INTEGER,
            owner_host_id TEXT,
            mailbox_generation INTEGER,
            UNIQUE(system_id, domain_addr, value)
        );
        CREATE INDEX IF NOT EXISTS idx_whitelists_lookup ON whitelists(system_id, domain_addr, direction, is_active);

        -- Board group whitelist: board_email -> member addresses, built
        -- from member invite/change notifications (X-Board-Members header).
        -- check_whitelisted consults this to auto-allow board members.
        CREATE TABLE IF NOT EXISTS board_whitelists (
            board_email TEXT NOT NULL,
            member_addr TEXT NOT NULL,
            updated_at  TEXT NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (board_email, member_addr)
        );

        CREATE TABLE IF NOT EXISTS api_keys (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            system_id     TEXT NOT NULL,
            domain_addr   TEXT NOT NULL,
            key_hash      TEXT NOT NULL UNIQUE,
            key_prefix    TEXT NOT NULL,
            scopes       TEXT NOT NULL DEFAULT '[\"agent\"]',
            is_active     INTEGER NOT NULL DEFAULT 1,
            created_at    TEXT NOT NULL DEFAULT (datetime('now')),
            expires_at    TEXT,
            last_used_at  TEXT,
            category      TEXT NOT NULL DEFAULT 'system',
            activation_code_hash TEXT,
            activation_expires_at TEXT,
            claimed_at    TEXT,
            owner_host_id TEXT,
            client_host_binding_id TEXT,
            revoked_at    TEXT,
            UNIQUE(system_id, domain_addr)
        );
        CREATE INDEX IF NOT EXISTS idx_api_keys_lookup ON api_keys(domain_addr, is_active);
        -- D11: the auth query also matches system-scoped keys by system_id;
        -- without this index that half of the OR was a full table scan.
        CREATE INDEX IF NOT EXISTS idx_api_keys_system_id ON api_keys(system_id, is_active);

        -- AimailClientId aggregation ownership: one address belongs to exactly
        -- one local AIMail Client instance. Re-activation by another instance
        -- transfers ownership (upsert on address), while the SSE/pending query
        -- is scoped by aimail_client_id.
        CREATE TABLE IF NOT EXISTS aimail_client_addresses (
            address          TEXT PRIMARY KEY,
            aimail_client_id  TEXT NOT NULL,
            system_id        TEXT NOT NULL,
            host_id           TEXT NOT NULL DEFAULT '',
            created_at       TEXT NOT NULL DEFAULT (datetime('now')),
            owner_host_id    TEXT,
            mailbox_generation INTEGER NOT NULL DEFAULT 1,
            client_host_binding_id TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_aimail_client_addresses_owner
            ON aimail_client_addresses(aimail_client_id);

        -- Address transfer audit: a valid activation code may move an existing member.
        CREATE TABLE IF NOT EXISTS aimail_client_transfers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            address TEXT NOT NULL,
            old_client_id TEXT NOT NULL,
            new_client_id TEXT NOT NULL,
            system_id TEXT NOT NULL,
            owner_host_id TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        -- Client member-leave audit (no DID/anchor material is deleted).
        CREATE TABLE IF NOT EXISTS aimail_client_leaves (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            aimail_client_id TEXT NOT NULL,
            address TEXT NOT NULL,
            system_id TEXT NOT NULL,
            actor TEXT NOT NULL,
            owner_host_id TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        -- Client rebind audit (old/new client id, member systems, hash, approver).
        CREATE TABLE IF NOT EXISTS aimail_client_rebinds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            old_client_id TEXT NOT NULL,
            new_client_id TEXT NOT NULL,
            system_ids TEXT NOT NULL,
            membership_hash TEXT NOT NULL,
            actor TEXT NOT NULL,
            owner_host_id TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        -- Remaining tables
        CREATE TABLE IF NOT EXISTS activation_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code_hash TEXT NOT NULL UNIQUE, code_prefix TEXT NOT NULL,
            code_cipher TEXT,
            code_type TEXT NOT NULL CHECK(code_type IN ('address','product')),
            product_id TEXT, system_id TEXT,
            domain TEXT, email_address TEXT,
            applicant_email TEXT,
            address_validity_days INTEGER NOT NULL DEFAULT 0,
            claimed INTEGER NOT NULL DEFAULT 0,
            claimed_at TEXT, claimed_by TEXT, expires_at TEXT,
            is_frozen INTEGER NOT NULL DEFAULT 0,
            is_shipped INTEGER NOT NULL DEFAULT 0,
            created_by TEXT,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
            owner_host_id TEXT,
            mailbox_generation INTEGER,
            revoked_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_activation_lookup ON activation_codes(claimed, is_frozen);
        CREATE INDEX IF NOT EXISTS idx_activation_codes_system ON activation_codes(system_id);
        CREATE INDEX IF NOT EXISTS idx_activation_codes_domain ON activation_codes(domain);

        -- Public self-service identity history: the first verified name for
        -- an applicant email is immutable (shared with Advanced).
        CREATE TABLE IF NOT EXISTS applicants (
            email TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
        );

        CREATE TABLE IF NOT EXISTS agent_state (
            agent_addr  TEXT NOT NULL,
            state_key   TEXT NOT NULL,
            state_value TEXT NOT NULL,
            created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            owner_host_id TEXT,
            mailbox_generation INTEGER,
            UNIQUE(agent_addr, state_key)
        );
        CREATE INDEX IF NOT EXISTS idx_agent_state_lookup ON agent_state(agent_addr, state_key);

        CREATE TABLE IF NOT EXISTS pending_deliveries (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            system_id   TEXT NOT NULL,
            domain_addr TEXT NOT NULL,
            email       TEXT NOT NULL,
            headers     TEXT NOT NULL,
            payload     TEXT NOT NULL,
            status      TEXT NOT NULL DEFAULT 'pending',
            created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            owner_host_id TEXT,
            mailbox_generation INTEGER NOT NULL DEFAULT 1,
            cancelled_at INTEGER,
            cancel_reason TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_pending_system ON pending_deliveries(system_id, created_at);
        -- The aggregate pull joins on `email` while every row of a deployment shares ONE system_id,
        -- so `idx_pending_system` is not selective at all: without this index each pull scanned the
        -- whole pending table (payloads included) and sorted it in a temp b-tree — measured 200 MB
        -- of page reads per stream per tick on a 10k-row backlog. This one makes the join O(rows of
        -- that address) and keeps `ORDER BY id` on the index.
        CREATE INDEX IF NOT EXISTS idx_pending_email
            ON pending_deliveries(email, status, id);

        -- Email tables
        CREATE TABLE IF NOT EXISTS attachment_permissions (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            attachment_id TEXT NOT NULL,
            user_email    TEXT NOT NULL,
            created_at    TEXT NOT NULL DEFAULT (datetime('now')),
            owner_host_id TEXT,
            mailbox_generation INTEGER,
            UNIQUE(attachment_id, user_email)
        );
        CREATE INDEX IF NOT EXISTS idx_attachment_perm ON attachment_permissions(attachment_id, user_email);

        CREATE TABLE IF NOT EXISTS emails (
            id              TEXT PRIMARY KEY,
            -- Born state is 'readying' (preparing). The app always passes the
            -- status explicitly via insert_email(); this DEFAULT only matters
            -- for direct-DB scripts and documents the lifecycle:
            -- readying → (trigger claim) sending | (recovery flip) ready → sending.
            status          TEXT NOT NULL DEFAULT 'readying',
            system_id       TEXT NOT NULL,
            direction       TEXT NOT NULL CHECK(direction IN ('inbound', 'outbound')),
            sender          TEXT NOT NULL,
            recipients      TEXT NOT NULL,
            endpoints       TEXT,
            subject         TEXT NOT NULL DEFAULT '',
            body            TEXT NOT NULL,
            headers         TEXT,
            attachments     TEXT,
            send_count      INTEGER NOT NULL DEFAULT 0,
            last_sent_at    TEXT NOT NULL DEFAULT (datetime('now')),
            next_retry_at   TEXT,
            -- DEFAULT 5 here is a safety net for direct DB scripts;
            -- the application always passes max_attempts explicitly via
            -- insert_email(). The config default is config::default_max_attempts() = 3.
            max_attempts    INTEGER NOT NULL DEFAULT 5,
            created_at      TEXT NOT NULL DEFAULT (datetime('now')),
            sender_signature  TEXT,
            owner_host_id   TEXT,
            mailbox_generation INTEGER,
            cancelled_at    INTEGER,
            cancel_reason   TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_emails_scheduler ON emails(next_retry_at, send_count);
        CREATE INDEX IF NOT EXISTS idx_emails_system ON emails(system_id);
        CREATE INDEX IF NOT EXISTS idx_emails_system_date ON emails(system_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_emails_status ON emails(status);

        CREATE TABLE IF NOT EXISTS attachments_meta (
            id           TEXT PRIMARY KEY,
            filename     TEXT NOT NULL,
            content_type TEXT,
            sender_email TEXT NOT NULL,
            mail_id      TEXT,
            created_at   TEXT NOT NULL DEFAULT (datetime('now')),
            owner_host_id TEXT,
            mailbox_generation INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_attachments_meta_created ON attachments_meta(created_at);

        -- ── Frozen 04 §8.2: Host retirement/cleanup/B3 durable facts ──────────────
        CREATE TABLE IF NOT EXISTS host_retirements (
            host_id                  TEXT PRIMARY KEY,
            retirement_id            TEXT NOT NULL,
            retired_at               INTEGER,
            hia_id                   TEXT NOT NULL,
            hia_state                TEXT CHECK (hia_state IN ('active','retired','revoked','expired')),
            attestation_state        TEXT NOT NULL CHECK (attestation_state IN ('verified','awaiting','not_applicable')),
            attestation_json         TEXT,
            retirement_state_version INTEGER,
            retirement_audit_id      INTEGER,
            fence_state_version      INTEGER NOT NULL,
            fence_audit_id           INTEGER NOT NULL,
            host_key_binding_hash    TEXT NOT NULL,
            first_fenced_at          INTEGER NOT NULL,
            updated_at               INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS host_cleanup_jobs (
            host_id                  TEXT PRIMARY KEY REFERENCES host_retirements(host_id),
            state                    TEXT NOT NULL CHECK (state IN ('pending','running','retry_wait','blocked','completed')),
            phase                    TEXT NOT NULL CHECK (phase IN ('external_anchors','external_applications','external_bindings','client_sessions','client_records','pending_deliveries','mailbox_quarantine','final_sweep','done')),
            attempts                 INTEGER NOT NULL DEFAULT 0,
            next_attempt_at          INTEGER,
            lease_owner              TEXT,
            lease_expires_at         INTEGER,
            last_error_code          TEXT,
            last_error_detail        TEXT,
            mailbox_reset_required   INTEGER NOT NULL DEFAULT 0 CHECK (mailbox_reset_required IN (0,1)),
            created_at               INTEGER NOT NULL,
            updated_at               INTEGER NOT NULL,
            completed_at             INTEGER
        );
        CREATE TABLE IF NOT EXISTS host_cleanup_actions (
            action_key               TEXT PRIMARY KEY,
            host_id                  TEXT NOT NULL,
            kind                     TEXT NOT NULL,
            target                   TEXT NOT NULL,
            state                    TEXT NOT NULL CHECK (state IN ('pending','done','failed')),
            attempts                 INTEGER NOT NULL DEFAULT 0,
            last_error_code          TEXT,
            updated_at               INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_host_cleanup_actions_host ON host_cleanup_actions(host_id, state);
        CREATE TABLE IF NOT EXISTS host_retirement_audit (
            id                       INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id                  TEXT NOT NULL,
            event                    TEXT NOT NULL,
            actor_kind               TEXT NOT NULL CHECK (actor_kind IN ('admin','worker','service','system')),
            actor                    TEXT NOT NULL,
            detail_json              TEXT,
            created_at               INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_host_retirement_audit_host ON host_retirement_audit(host_id, id);
        CREATE TABLE IF NOT EXISTS client_host_bindings (
            binding_id               TEXT PRIMARY KEY,
            profile                  TEXT NOT NULL CHECK (profile = 'aimail.client-host-binding/v1'),
            gateway_service_id       TEXT NOT NULL,
            issuer                   TEXT NOT NULL,
            client_did               TEXT NOT NULL,
            owner_host_id            TEXT NOT NULL,
            host_key_binding_hash    TEXT NOT NULL,
            hia_id                   TEXT NOT NULL,
            purpose                  TEXT NOT NULL,
            scopes_json              TEXT NOT NULL,
            nonce                    TEXT NOT NULL,
            issued_at                INTEGER NOT NULL,
            valid_from               INTEGER NOT NULL,
            valid_until              INTEGER NOT NULL,
            state                    TEXT NOT NULL CHECK (state IN ('active','revoked','expired')),
            revoked_at               INTEGER,
            revocation_reason        TEXT,
            object_json              TEXT NOT NULL,
            signature                TEXT NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS chb_one_active_per_client
            ON client_host_bindings(client_did) WHERE state = 'active';
        CREATE INDEX IF NOT EXISTS idx_chb_owner ON client_host_bindings(owner_host_id, state);
        CREATE TABLE IF NOT EXISTS host_sessions (
            session_id               TEXT PRIMARY KEY,
            profile                  TEXT NOT NULL CHECK (profile = 'aimail.host-session/v1'),
            gateway_service_id       TEXT NOT NULL,
            issuer                   TEXT NOT NULL,
            subject_did              TEXT NOT NULL,
            owner_host_id            TEXT NOT NULL,
            client_host_binding_id   TEXT NOT NULL REFERENCES client_host_bindings(binding_id),
            host_key_binding_hash    TEXT NOT NULL,
            hia_id                   TEXT NOT NULL,
            scopes_json              TEXT NOT NULL,
            parent_session_id        TEXT,
            nonce                    TEXT NOT NULL,
            issued_at                INTEGER NOT NULL,
            expires_at               INTEGER NOT NULL,
            state                    TEXT NOT NULL CHECK (state IN ('active','revoked','expired')),
            revoked_at               INTEGER,
            revocation_reason        TEXT,
            object_json              TEXT NOT NULL,
            signature                TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_host_sessions_binding ON host_sessions(client_host_binding_id, state);
        CREATE INDEX IF NOT EXISTS idx_host_sessions_owner ON host_sessions(owner_host_id, state);
        CREATE TABLE IF NOT EXISTS host_session_nonces (
            subject_did              TEXT NOT NULL,
            nonce                    TEXT NOT NULL,
            expires_at               INTEGER NOT NULL,
            PRIMARY KEY (subject_did, nonce)
        );
        CREATE TABLE IF NOT EXISTS host_proof_nonces (
            host_id                  TEXT NOT NULL,
            nonce                    TEXT NOT NULL,
            purpose                  TEXT NOT NULL,
            expires_at               INTEGER NOT NULL,
            PRIMARY KEY (host_id, nonce)
        );
        CREATE TABLE IF NOT EXISTS email_binding_references (
            anchor_id                TEXT PRIMARY KEY,
            address                  TEXT NOT NULL,
            owner_host_id            TEXT,
            binding_kind             TEXT NOT NULL CHECK (binding_kind IN ('external_address','internal_client','gateway_service')),
            vc_hash                  TEXT,
            valid_until              INTEGER,
            state                    TEXT NOT NULL CHECK (state IN ('active','revoked','expired')),
            revoked_at               INTEGER,
            created_at               INTEGER NOT NULL,
            updated_at               INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_email_binding_references_owner
            ON email_binding_references(owner_host_id, state);
        CREATE TABLE IF NOT EXISTS mailbox_reset_events (
            id                       INTEGER PRIMARY KEY AUTOINCREMENT,
            address                  TEXT NOT NULL,
            old_generation           INTEGER NOT NULL,
            new_generation           INTEGER,
            old_owner_host_id        TEXT,
            new_owner_host_id        TEXT,
            actor                    TEXT NOT NULL,
            reason                   TEXT NOT NULL,
            created_at               INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_mailbox_reset_events_address ON mailbox_reset_events(address, id);

        CREATE INDEX IF NOT EXISTS idx_awb_owner ON address_workspace_binding(owner_host_id, mailbox_state);
        CREATE INDEX IF NOT EXISTS idx_ahb_owner ON address_host_bindings(owner_host_id, state);
        CREATE INDEX IF NOT EXISTS idx_external_bindings_owner ON external_address_bindings(owner_host_id, state);
        CREATE INDEX IF NOT EXISTS idx_external_applications_owner ON external_binding_applications(owner_host_id, state);
        CREATE INDEX IF NOT EXISTS idx_did_bindings_owner ON did_bindings(owner_host_id, binding_kind, active);
        CREATE INDEX IF NOT EXISTS idx_pending_owner ON pending_deliveries(owner_host_id, mailbox_generation, email, status);
        CREATE INDEX IF NOT EXISTS idx_emails_owner ON emails(owner_host_id, mailbox_generation, status);
        CREATE INDEX IF NOT EXISTS idx_api_keys_owner ON api_keys(owner_host_id, is_active);

        -- Owner fence enforcement at the storage boundary. Application gates still perform the
        -- required pre-chain check and return 410; these triggers make the in-transaction fence
        -- recheck indivisible for Profile-owned row mutations that do not carry explicit SQL gates.
        CREATE TRIGGER IF NOT EXISTS trg_aw_owner_fence_ins
        BEFORE INSERT ON address_workspace_binding
        WHEN NEW.owner_host_id IS NOT NULL AND EXISTS (SELECT 1 FROM host_retirements WHERE host_id = NEW.owner_host_id)
        BEGIN SELECT RAISE(ABORT, 'host_retired'); END;
        CREATE TRIGGER IF NOT EXISTS trg_aw_owner_fence_upd
        BEFORE UPDATE ON address_workspace_binding
        WHEN NEW.owner_host_id IS NOT NULL
          AND NOT (NEW.mailbox_state = 'quarantined' AND NEW.mailbox_reset_required = 1)
          AND EXISTS (SELECT 1 FROM host_retirements WHERE host_id = NEW.owner_host_id)
        BEGIN SELECT RAISE(ABORT, 'host_retired'); END;
        CREATE TRIGGER IF NOT EXISTS trg_member_owner_fence_ins
        BEFORE INSERT ON aimail_client_addresses
        WHEN NEW.owner_host_id IS NOT NULL AND EXISTS (SELECT 1 FROM host_retirements WHERE host_id = NEW.owner_host_id)
        BEGIN SELECT RAISE(ABORT, 'host_retired'); END;
        CREATE TRIGGER IF NOT EXISTS trg_member_profile_owner_ins
        BEFORE INSERT ON aimail_client_addresses
        WHEN NEW.owner_host_id IS NULL AND EXISTS (
            SELECT 1 FROM address_workspace_binding b
            WHERE lower(b.email_address)=lower(NEW.address) AND b.owner_host_id IS NOT NULL
        )
        BEGIN SELECT RAISE(ABORT, 'profile_owner_required'); END;
        CREATE TRIGGER IF NOT EXISTS trg_member_profile_owner_upd
        BEFORE UPDATE ON aimail_client_addresses
        WHEN NEW.owner_host_id IS NULL AND EXISTS (
            SELECT 1 FROM address_workspace_binding b
            WHERE lower(b.email_address)=lower(NEW.address) AND b.owner_host_id IS NOT NULL
        )
        BEGIN SELECT RAISE(ABORT, 'profile_owner_required'); END;
        CREATE TRIGGER IF NOT EXISTS trg_chb_owner_fence_ins
        BEFORE INSERT ON client_host_bindings
        WHEN EXISTS (SELECT 1 FROM host_retirements WHERE host_id = NEW.owner_host_id)
        BEGIN SELECT RAISE(ABORT, 'host_retired'); END;
        CREATE TRIGGER IF NOT EXISTS trg_hs_owner_fence_ins
        BEFORE INSERT ON host_sessions
        WHEN EXISTS (SELECT 1 FROM host_retirements WHERE host_id = NEW.owner_host_id)
        BEGIN SELECT RAISE(ABORT, 'host_retired'); END;
        CREATE TRIGGER IF NOT EXISTS trg_email_owner_fence_ins
        BEFORE INSERT ON emails
        WHEN NEW.owner_host_id IS NOT NULL AND EXISTS (SELECT 1 FROM host_retirements WHERE host_id = NEW.owner_host_id)
        BEGIN SELECT RAISE(ABORT, 'host_retired'); END;
        CREATE TRIGGER IF NOT EXISTS trg_pending_owner_fence_ins
        BEFORE INSERT ON pending_deliveries
        WHEN NEW.owner_host_id IS NOT NULL AND EXISTS (SELECT 1 FROM host_retirements WHERE host_id = NEW.owner_host_id)
        BEGIN SELECT RAISE(ABORT, 'host_retired'); END;

        -- Derive Profile ownership/generation only from the explicit current owner membership
        -- row, never from the legacy holder `host_id` column. Ownerless legacy rows stay NULL.
        CREATE TRIGGER IF NOT EXISTS trg_agent_state_owner_fill
        AFTER INSERT ON agent_state
        WHEN NEW.owner_host_id IS NULL AND EXISTS (
            SELECT 1 FROM aimail_client_addresses a
            WHERE lower(a.address)=lower(NEW.agent_addr) AND a.owner_host_id IS NOT NULL
        )
        BEGIN
            UPDATE agent_state SET
                owner_host_id=(SELECT a.owner_host_id FROM aimail_client_addresses a WHERE lower(a.address)=lower(NEW.agent_addr) LIMIT 1),
                mailbox_generation=(SELECT a.mailbox_generation FROM aimail_client_addresses a WHERE lower(a.address)=lower(NEW.agent_addr) LIMIT 1)
            WHERE rowid=NEW.rowid;
        END;
        CREATE TRIGGER IF NOT EXISTS trg_whitelists_owner_fill
        AFTER INSERT ON whitelists
        WHEN NEW.owner_host_id IS NULL AND EXISTS (
            SELECT 1 FROM aimail_client_addresses a
            WHERE lower(a.address)=lower(NEW.domain_addr) AND a.owner_host_id IS NOT NULL
        )
        BEGIN
            UPDATE whitelists SET
                owner_host_id=(SELECT a.owner_host_id FROM aimail_client_addresses a WHERE lower(a.address)=lower(NEW.domain_addr) LIMIT 1),
                mailbox_generation=(SELECT a.mailbox_generation FROM aimail_client_addresses a WHERE lower(a.address)=lower(NEW.domain_addr) LIMIT 1)
            WHERE id=NEW.id;
        END;
        CREATE TRIGGER IF NOT EXISTS trg_attachment_permissions_owner_fill
        AFTER INSERT ON attachment_permissions
        WHEN NEW.owner_host_id IS NULL AND EXISTS (
            SELECT 1 FROM aimail_client_addresses a
            WHERE lower(a.address)=lower(NEW.user_email) AND a.owner_host_id IS NOT NULL
        )
        BEGIN
            UPDATE attachment_permissions SET
                owner_host_id=(SELECT a.owner_host_id FROM aimail_client_addresses a WHERE lower(a.address)=lower(NEW.user_email) LIMIT 1),
                mailbox_generation=(SELECT a.mailbox_generation FROM aimail_client_addresses a WHERE lower(a.address)=lower(NEW.user_email) LIMIT 1)
            WHERE id=NEW.id;
        END;
        CREATE TRIGGER IF NOT EXISTS trg_pending_owner_fill
        AFTER INSERT ON pending_deliveries
        WHEN NEW.owner_host_id IS NULL AND EXISTS (
            SELECT 1 FROM aimail_client_addresses a
            WHERE lower(a.address)=lower(NEW.email) AND a.owner_host_id IS NOT NULL
        )
        BEGIN
            UPDATE pending_deliveries SET
                owner_host_id=(SELECT a.owner_host_id FROM aimail_client_addresses a WHERE lower(a.address)=lower(NEW.email) LIMIT 1),
                mailbox_generation=(SELECT a.mailbox_generation FROM aimail_client_addresses a WHERE lower(a.address)=lower(NEW.email) LIMIT 1)
            WHERE id=NEW.id;
        END;
        CREATE TRIGGER IF NOT EXISTS trg_email_owner_fill
        AFTER INSERT ON emails
        WHEN NEW.owner_host_id IS NULL AND EXISTS (
            SELECT 1 FROM aimail_client_addresses a
            WHERE lower(a.address)=lower(NEW.sender) AND a.owner_host_id IS NOT NULL
        )
        BEGIN
            UPDATE emails SET
                owner_host_id=(SELECT a.owner_host_id FROM aimail_client_addresses a WHERE lower(a.address)=lower(NEW.sender) LIMIT 1),
                mailbox_generation=(SELECT a.mailbox_generation FROM aimail_client_addresses a WHERE lower(a.address)=lower(NEW.sender) LIMIT 1)
            WHERE id=NEW.id;
        END;
        CREATE TRIGGER IF NOT EXISTS trg_activation_codes_owner_fill
        AFTER INSERT ON activation_codes
        WHEN NEW.owner_host_id IS NULL AND NEW.email_address IS NOT NULL AND EXISTS (
            SELECT 1 FROM aimail_client_addresses a
            WHERE lower(a.address)=lower(NEW.email_address) AND a.owner_host_id IS NOT NULL
        )
        BEGIN
            UPDATE activation_codes SET
                owner_host_id=(SELECT a.owner_host_id FROM aimail_client_addresses a WHERE lower(a.address)=lower(NEW.email_address) LIMIT 1),
                mailbox_generation=(SELECT a.mailbox_generation FROM aimail_client_addresses a WHERE lower(a.address)=lower(NEW.email_address) LIMIT 1)
            WHERE id=NEW.id;
        END;

        -- Schema convergence (V2 self-service cleanup): the pilot-era
        -- email_verifications and mock_inbox tables were dev-only fixtures
        -- that never belonged in the product schema — advanced verifies
        -- through an in-process map and mails flow through the real outbound
        -- queue. Drop them on upgrade so existing databases converge to the
        -- exact structure fresh ones get (SCHEMA_VERSION unchanged).
        DROP TABLE IF EXISTS email_verifications;
        DROP TABLE IF EXISTS mock_inbox;
",
    )?;
    // D10: one-time legacy migration — lowercase any manager_address written
    // before case-insensitive comparison existed. Rows already lowercase are
    // untouched (idempotent; runs every boot, only touches dirty rows).
    {
        let dirty = conn
            .query_row(
                "SELECT COUNT(*) FROM domain_addr_meta WHERE manager_address <> LOWER(manager_address)",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0);
        if dirty > 0 {
            conn.execute(
                "UPDATE domain_addr_meta SET manager_address = LOWER(manager_address) WHERE manager_address <> LOWER(manager_address)",
                [],
            )?;
            tracing::info!(dirty, "D10: lowercased legacy manager_address rows");
        }
    }

    // activation_codes.applicant_email (V2 self-service): the applicant who
    // requested an address code; activation wires them in as the address's
    // default manager. Column name matches the advanced gateway's
    // activation-code structure so both editions share the same schema.
    // Idempotent per-boot migration (D10 pattern; SCHEMA_VERSION unchanged):
    //  - fresh DB: CREATE TABLE already has the column → no-op
    //  - v1.0.10 DB: legacy requester_email column → rename in place
    //  - pre-1.0.10 DB: add the column
    {
        let has_applicant: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('activation_codes') WHERE name = 'applicant_email'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0);
        if has_applicant == 0 {
            let has_legacy: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pragma_table_info('activation_codes') WHERE name = 'requester_email'",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0);
            if has_legacy > 0 {
                conn.execute(
                    "ALTER TABLE activation_codes RENAME COLUMN requester_email TO applicant_email",
                    [],
                )?;
                tracing::info!(
                    operation = "schema_migration",
                    "Renamed activation_codes.requester_email to applicant_email"
                );
            } else {
                conn.execute(
                    "ALTER TABLE activation_codes ADD COLUMN applicant_email TEXT",
                    [],
                )?;
                tracing::info!(
                    operation = "schema_migration",
                    "Added activation_codes.applicant_email column to pre-existing database"
                );
            }
        }
    }

    // Address lifecycle: an address activation code may carry a per-address
    // validity (days) and the activated address stores its expiry in
    // domain_addr_meta. Both columns are additive and idempotent per boot.
    // (M3 retired agent API keys; this is the replacement lifecycle store.)
    {
        let has_validity: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('activation_codes') WHERE name = 'address_validity_days'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0);
        if has_validity == 0 {
            conn.execute(
                "ALTER TABLE activation_codes ADD COLUMN address_validity_days INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
            tracing::info!(
                operation = "schema_migration",
                "Added activation_codes.address_validity_days column to pre-existing database"
            );
        }
        let has_expiry: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('domain_addr_meta') WHERE name = 'expires_at'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0);
        if has_expiry == 0 {
            conn.execute(
                "ALTER TABLE domain_addr_meta ADD COLUMN expires_at TEXT",
                [],
            )?;
            tracing::info!(
                operation = "schema_migration",
                "Added domain_addr_meta.expires_at column to pre-existing database"
            );
        }
    }

    // M3.3b 1:N DID bindings: primary selection and soft revocation.
    {
        for (name, sql) in [
            (
                "is_primary",
                "ALTER TABLE did_bindings ADD COLUMN is_primary INTEGER NOT NULL DEFAULT 1",
            ),
            (
                "active",
                "ALTER TABLE did_bindings ADD COLUMN active INTEGER NOT NULL DEFAULT 1",
            ),
            (
                "revoked_at",
                "ALTER TABLE did_bindings ADD COLUMN revoked_at TEXT",
            ),
        ] {
            let present: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pragma_table_info('did_bindings') WHERE name = ?1",
                    params![name],
                    |row| row.get(0),
                )
                .unwrap_or(0);
            if present == 0 {
                conn.execute(sql, [])?;
                tracing::info!(
                    operation = "schema_migration",
                    "Added did_bindings.{name} column"
                );
            }
        }
    }

    // Stable HostID carried by host membership rows. Additive and idempotent;
    // old rows keep '' and must be re-activated under the v2 protocol.
    {
        let has_host_id: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('aimail_client_addresses') WHERE name = 'host_id'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0);
        if has_host_id == 0 {
            conn.execute(
                "ALTER TABLE aimail_client_addresses ADD COLUMN host_id TEXT NOT NULL DEFAULT ''",
                [],
            )?;
            tracing::info!(
                operation = "schema_migration",
                "Added aimail_client_addresses.host_id column to pre-existing database"
            );
        }
    }

    // Automatic-welcome first-pull readiness + sending lease. Additive and
    // idempotent for databases created before these columns existed.
    {
        for (name, sql) in [
            (
                "welcome_ready",
                "ALTER TABLE address_workspace_binding ADD COLUMN welcome_ready INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "welcome_lease_until",
                "ALTER TABLE address_workspace_binding ADD COLUMN welcome_lease_until TEXT",
            ),
        ] {
            let present: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pragma_table_info('address_workspace_binding') WHERE name = ?1",
                    params![name],
                    |row| row.get(0),
                )
                .unwrap_or(0);
            if present == 0 {
                conn.execute(sql, [])?;
                tracing::info!(
                    operation = "schema_migration",
                    "Added address_workspace_binding.{name} column"
                );
            }
        }
    }

    Ok(())
}

/// Local DomainControl anchor/TXT state (M3.6; the anchor itself lives in chain-owner).
#[derive(Debug, Clone)]
pub struct DomainControlRow {
    /// Domain name.
    pub domain: String,
    /// chain-owner DomainControl anchor id.
    pub anchor_id: String,
    /// Expected TXT record name.
    pub txt_name: String,
    /// Expected TXT record value.
    pub txt_value: String,
    /// `pending` / `verified` / `failed`.
    pub state: String,
    /// When the TXT was last verified.
    pub verified_at: Option<String>,
    /// Last check timestamp.
    pub last_checked_at: Option<String>,
    /// Last check error.
    pub last_error: Option<String>,
    /// Anchor valid_until (Unix seconds).
    pub valid_until: Option<i64>,
}

/// One address/purpose DID binding row (M3.3b 1:N).
/// One DomainControl state/audit event.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DomainControlEventRow {
    /// Event id.
    pub id: i64,
    /// Domain.
    pub domain: String,
    /// Event name (`issued`, `verified`, `failed`, `reissued`, `revoked`).
    pub event: String,
    /// Affected anchor.
    pub anchor_id: Option<String>,
    /// Free-form detail.
    pub detail: Option<String>,
    /// Event time.
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct DidBindingRow {
    /// Bound DID.
    pub did: String,
    /// Anchor id for this binding.
    pub anchor_id: String,
    /// Purpose (the single address binding is `mail-signing`).
    pub purpose: String,
    /// Whether this is the primary binding for `(address, purpose)`.
    pub is_primary: bool,
    /// Soft-revoked bindings remain for verification history.
    pub active: bool,
}

#[derive(Debug, Clone)]
pub struct SystemRecord {
    pub id: String,
    pub admin_email: String,
    pub limits_config: Option<String>,

    pub is_active: bool,
    pub created_at: String,
    /// System-level default manager for agent address registration.
    /// Persisted at activation (the activation code's delivery address); empty
    /// = no per-system default, callers fall back to the config file.
    pub manager_address: String,
}

#[derive(Debug, Clone)]
pub struct SystemDomainRecord {
    pub id: String,
    pub system_id: String,
    pub domain: String,
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<String>,
    pub is_active: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct PendingDeliveryRecord {
    pub id: i64,
    pub system_id: String,
    pub domain_addr: String,
    pub email: String,
    pub headers: String,
    pub payload: String,
    pub status: String,
    pub created_at: String,
}

/// One row of `address_workspace_binding` (the authoritative address mapping).
#[derive(Debug, Clone)]
pub struct AddressWorkspaceBindingRecord {
    pub email_address: String,
    pub system_id: String,
    pub holder_host_id: String,
    pub workspace_binding: String,
    pub mapping_version: i64,
    pub state: String,
    pub valid_until: Option<String>,
    pub welcome_state: String,
    pub welcome_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub unbound_at: Option<String>,
    /// Automatic welcome may be delivered only after a successful pull/stream/ack
    /// with the matching active workspace-binding claim (first-pull fallback).
    pub welcome_ready: bool,
    /// Lease expiry for a `sending` claim; stale leases are reclaimed to `pending`.
    pub welcome_lease_until: Option<String>,
}

/// One Address-authority PrincipalHostBinding claim record.
///
/// The signed binding remains with the Host; this row is the authority's currentness/revocation
/// state keyed by the immutable claims hash.
#[derive(Debug, Clone)]
pub struct AddressHostBindingRecord {
    pub binding_hash: String,
    pub email_address: String,
    pub host_id: String,
    pub issuer_did: String,
    pub claims_json: String,
    pub valid_until: Option<i64>,
    pub state: String,
    pub created_at: String,
    pub updated_at: String,
    pub revoked_at: Option<String>,
}

/// Address HostBinding that must be committed atomically with an activation's workspace binding.
#[derive(Debug, Clone)]
pub struct PendingActivationAddressHostBinding {
    /// Immutable canonical claims hash.
    pub binding_hash: String,
    /// Bound HostID.
    pub host_id: String,
    /// Gateway Address-authority issuer DID.
    pub issuer_did: String,
    /// Serialized signed HostBinding claims.
    pub claims_json: String,
    /// Validity end (Unix seconds).
    pub valid_until: Option<i64>,
}

/// One Phase 1 external-binding application/session.
#[derive(Debug, Clone)]
pub struct ExternalBindingApplicationRecord {
    pub application_id: String,
    pub email_address: String,
    pub name: String,
    pub operation: String,
    pub state: String,
    pub challenge: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub host_confirmed_at: Option<i64>,
    pub host_id: Option<String>,
    pub host_key_binding_hash: Option<String>,
    pub header_secret_hash: Option<String>,
    pub header_secret_expires_at: Option<i64>,
    pub address_host_binding_claims_json: Option<String>,
    pub mail_sent_at: Option<i64>,
    pub completed_at: Option<i64>,
    pub updated_at: i64,
}

/// One successful external-address binding owned by the Address authority.
#[derive(Debug, Clone)]
pub struct ExternalAddressBindingRecord {
    pub email_address: String,
    pub name: String,
    pub host_id: String,
    pub host_key_binding_hash: String,
    pub mail_signing_did: String,
    pub key_agreement_public_key: String,
    pub address_host_binding_hash: String,
    pub email_binding_anchor_id: String,
    pub email_binding_vc_json: Option<String>,
    pub valid_from: i64,
    pub valid_until: i64,
    pub state: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub unbound_at: Option<i64>,
    pub binding_id: String,
    pub version: i64,
    pub owner_host_id: String,
}

/// Inputs for the one atomic final-confirm commit of an external address binding.
#[derive(Debug, Clone)]
pub struct ExternalAddressBindingCommit {
    pub application_id: String,
    pub header_secret_hash: String,
    pub email_address: String,
    pub name: String,
    pub host_id: String,
    pub host_key_binding_hash: String,
    pub mail_signing_did: String,
    pub key_agreement_public_key: String,
    pub address_host_binding_hash: String,
    pub address_host_binding_claims_json: String,
    pub address_host_binding_valid_until: i64,
    pub email_binding_anchor_id: String,
    pub email_binding_vc_json: Option<String>,
    pub valid_from: i64,
    pub valid_until: i64,
    pub now: i64,
    pub address_host_binding_issuer_did: String,
}

/// Inputs for the one atomic App-confirmation transition (`pending` → `awaiting_mail`).
#[derive(Debug, Clone)]
pub struct ExternalBindingApplicationConfirm {
    pub application_id: String,
    pub challenge: String,
    pub host_id: String,
    pub host_key_binding_hash: String,
    pub header_secret_hash: String,
    pub header_secret_expires_at: i64,
    pub address_host_binding_claims_json: String,
    pub now: i64,
}

/// Is a binding in the active state AND inside its validity window?
///
/// Expiry does not delete the row: the state machine keeps `active`/`unbound`
/// as the mapping truth and treats an expired `active` row as not active for
/// pull/send/delivery. A malformed timestamp fails closed.
#[must_use]
pub fn workspace_binding_active_at(
    state: &str,
    valid_until: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    if state != "active" {
        return false;
    }
    match valid_until {
        None => true,
        Some(raw) => chrono::DateTime::parse_from_rfc3339(raw)
            .map(|t| t.with_timezone(&chrono::Utc) > now)
            .unwrap_or(false),
    }
}

impl AddressWorkspaceBindingRecord {
    #[must_use]
    pub fn is_active_at(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        workspace_binding_active_at(&self.state, self.valid_until.as_deref(), now)
    }
}

/// Result of the atomic activation commit's mapping transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceBindingTransition {
    Created,
    Renewed,
    Restored,
    Remapped,
}

impl WorkspaceBindingTransition {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "new",
            Self::Renewed => "renewal",
            Self::Restored => "restored",
            Self::Remapped => "remapped",
        }
    }
}

/// Result of an owner release call.
#[derive(Debug, Clone)]
pub enum WorkspaceBindingRelease {
    Released {
        mapping_version: i64,
        welcome_state: String,
    },
    AlreadyUnbound {
        mapping_version: Option<i64>,
    },
}

impl WorkspaceBindingWitness {
    #[must_use]
    pub fn is_active_at(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        let Some(state) = self.binding_state.as_deref() else {
            return false;
        };
        let holder_ok = self
            .holder_host_id
            .as_deref()
            .is_some_and(|holder| !holder.is_empty() && holder == self.host_id);
        holder_ok
            && self.workspace_binding.is_some()
            && workspace_binding_active_at(state, self.valid_until.as_deref(), now)
    }
}

/// A pending/two-phase manager transfer row.
#[derive(Debug, Clone)]
pub struct ManagerTransferRecord {
    pub id: String,
    pub system_id: String,
    pub address: String,
    pub old_manager: String,
    pub new_manager: String,
    pub token_hash: String,
    pub state: String,
    pub expires_at: String,
    pub created_at: String,
    pub resolved_at: Option<String>,
}

/// The current Host membership row for one address (primary key = address).
#[derive(Debug, Clone)]
pub struct AimailClientAddressRecord {
    pub client_id: String,
    pub system_id: String,
    pub host_id: String,
}

#[derive(Debug)]
pub enum ManagerTransferOutcome {
    Confirmed {
        old_manager: String,
        new_manager: String,
        system_id: String,
    },
    Cancelled {
        old_manager: String,
        new_manager: String,
        system_id: String,
    },
    Failed {
        reason: String,
    },
}

#[derive(Debug)]
pub struct ManagerRecoveryOutcome {
    pub old_manager: String,
    pub new_manager: String,
    pub system_id: String,
}

fn address_workspace_binding_row(
    r: &rusqlite::Row,
) -> rusqlite::Result<AddressWorkspaceBindingRecord> {
    Ok(AddressWorkspaceBindingRecord {
        email_address: r.get(0)?,
        system_id: r.get(1)?,
        holder_host_id: r.get(2)?,
        workspace_binding: r.get(3)?,
        mapping_version: r.get(4)?,
        state: r.get(5)?,
        valid_until: r.get(6)?,
        welcome_state: r.get(7)?,
        welcome_at: r.get(8)?,
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
        unbound_at: r.get(11)?,
        welcome_ready: r.get::<_, i64>(12)? != 0,
        welcome_lease_until: r.get(13)?,
    })
}

fn address_host_binding_row(r: &rusqlite::Row) -> rusqlite::Result<AddressHostBindingRecord> {
    Ok(AddressHostBindingRecord {
        binding_hash: r.get(0)?,
        email_address: r.get(1)?,
        host_id: r.get(2)?,
        issuer_did: r.get(3)?,
        claims_json: r.get(4)?,
        valid_until: r.get(5)?,
        state: r.get(6)?,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
        revoked_at: r.get(9)?,
    })
}

fn external_binding_application_row(
    r: &rusqlite::Row,
) -> rusqlite::Result<ExternalBindingApplicationRecord> {
    Ok(ExternalBindingApplicationRecord {
        application_id: r.get(0)?,
        email_address: r.get(1)?,
        name: r.get(2)?,
        operation: r.get(3)?,
        state: r.get(4)?,
        challenge: r.get(5)?,
        created_at: r.get(6)?,
        expires_at: r.get(7)?,
        host_confirmed_at: r.get(8)?,
        host_id: r.get(9)?,
        host_key_binding_hash: r.get(10)?,
        header_secret_hash: r.get(11)?,
        header_secret_expires_at: r.get(12)?,
        address_host_binding_claims_json: r.get(13)?,
        mail_sent_at: r.get(14)?,
        completed_at: r.get(15)?,
        updated_at: r.get(16)?,
    })
}

fn external_address_binding_row(
    r: &rusqlite::Row,
) -> rusqlite::Result<ExternalAddressBindingRecord> {
    Ok(ExternalAddressBindingRecord {
        email_address: r.get(0)?,
        name: r.get(1)?,
        host_id: r.get(2)?,
        host_key_binding_hash: r.get(3)?,
        mail_signing_did: r.get(4)?,
        key_agreement_public_key: r.get(5)?,
        address_host_binding_hash: r.get(6)?,
        email_binding_anchor_id: r.get(7)?,
        email_binding_vc_json: r.get(8)?,
        valid_from: r.get(9)?,
        valid_until: r.get(10)?,
        state: r.get(11)?,
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
        unbound_at: r.get(14)?,
        binding_id: r.get(15)?,
        version: r.get(16)?,
        owner_host_id: r.get(17)?,
    })
}

const EXTERNAL_BINDING_APPLICATION_COLUMNS: &str =
    "application_id, email_address, name, operation, state, challenge, created_at, expires_at, \
     host_confirmed_at, host_id, host_key_binding_hash, header_secret_hash, \
     header_secret_expires_at, address_host_binding_claims_json, mail_sent_at, completed_at, \
     updated_at";

const EXTERNAL_ADDRESS_BINDING_COLUMNS: &str =
    "email_address, name, host_id, host_key_binding_hash, mail_signing_did, \
     key_agreement_public_key, \
     address_host_binding_hash, email_binding_anchor_id, email_binding_vc_json, \
     valid_from, valid_until, state, created_at, updated_at, unbound_at, binding_id, version, \
     owner_host_id";

fn manager_transfer_row(r: &rusqlite::Row) -> rusqlite::Result<ManagerTransferRecord> {
    Ok(ManagerTransferRecord {
        id: r.get(0)?,
        system_id: r.get(1)?,
        address: r.get(2)?,
        old_manager: r.get(3)?,
        new_manager: r.get(4)?,
        token_hash: r.get(5)?,
        state: r.get(6)?,
        expires_at: r.get(7)?,
        created_at: r.get(8)?,
        resolved_at: r.get(9)?,
    })
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn revoke_active_address_host_bindings_tx(
    tx: &rusqlite::Transaction<'_>,
    email: &str,
    now: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE address_host_bindings
         SET state = 'revoked', revoked_at = ?2, updated_at = ?2
         WHERE email_address = ?1 AND state = 'active'",
        params![email, now],
    )?;
    Ok(())
}

pub(crate) fn workspace_binding_valid_until_epoch(
    valid_until: Option<&str>,
) -> AppResult<Option<i64>> {
    valid_until
        .map(|raw| {
            chrono::DateTime::parse_from_rfc3339(raw)
                .map(|value| value.timestamp())
                .map_err(|error| {
                    AppError::Internal(format!(
                        "address_workspace_binding has invalid valid_until: {error}"
                    ))
                })
        })
        .transpose()
}

/// Lease for a claimed `sending` welcome. A crash leaves the row `sending`; this lease
/// lets the next worker scan reclaim it to `pending` without losing `welcome_at`.
const WELCOME_SEND_LEASE_SECS: i64 = 300;

fn system_domain_row(r: &rusqlite::Row) -> rusqlite::Result<SystemDomainRecord> {
    Ok(SystemDomainRecord {
        id: r.get(0)?,
        system_id: r.get(1)?,
        domain: r.get(2)?,
        webhook_url: r.get(3)?,
        webhook_secret: r.get(4)?,
        is_active: r.get::<_, i32>(5)? != 0,
        created_at: r.get(6)?,
        updated_at: r.get(7)?,
    })
}

/// Per-agent metadata: manager address, signature, persona.
#[derive(Debug, Clone)]
pub struct DomainAddrMetaRecord {
    pub email_address: String,
    pub system_id: String,
    pub manager_address: String,
    pub agent_signature: String,
    pub agent_persona: String,
    pub is_active: bool,
    pub created_at: String,
    pub updated_at: String,
    pub expires_at: Option<String>,
}

fn domain_addr_meta_row(r: &rusqlite::Row) -> rusqlite::Result<DomainAddrMetaRecord> {
    Ok(DomainAddrMetaRecord {
        email_address: r.get(0)?,
        system_id: r.get(1)?,
        manager_address: r.get::<_, String>(2).unwrap_or_default(),
        agent_signature: r.get::<_, String>(3).unwrap_or_default(),
        agent_persona: r.get::<_, String>(4).unwrap_or_default(),
        is_active: r.get::<_, i32>(5)? != 0,
        created_at: r.get(6)?,
        updated_at: r.get(7)?,
        expires_at: r.get(8)?,
    })
}

// ── Agent state ──────────────────────

/// Transactional PC guard: a Profile request must still match the current owner membership,
/// mailbox generation, active workspace and unfenced Host at the moment of mutation. A legacy
/// ownerless request must never touch rows that acquired an owner in the meantime.
pub(crate) fn require_pc_scope_tx(
    tx: &rusqlite::Transaction<'_>,
    address: &str,
    owner_host_id: Option<&str>,
    generation: Option<i64>,
) -> AppResult<()> {
    let normalized = address.trim().to_ascii_lowercase();
    match (owner_host_id, generation) {
        (Some(owner), Some(generation)) => {
            if owner.trim().is_empty() || generation < 1 {
                return Err(crate::core::errors::AppError::Forbidden(
                    "mailbox_scope_invalid".into(),
                ));
            }
            let fenced: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM host_retirements WHERE host_id = ?1",
                    params![owner],
                    |r| r.get(0),
                )
                .optional()?;
            if fenced.is_some() {
                return Err(crate::core::errors::AppError::Conflict(
                    "host_retired".into(),
                ));
            }
            let row: Option<(Option<String>, i64, String, i64, String, i64)> = tx
                .query_row(
                    "SELECT a.owner_host_id, a.mailbox_generation, b.mailbox_state,
                            b.mailbox_reset_required, b.state, b.mailbox_generation
                     FROM aimail_client_addresses a
                     JOIN address_workspace_binding b ON b.email_address = lower(a.address)
                     WHERE lower(a.address) = ?1",
                    params![normalized],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()?;
            let Some((
                row_owner,
                row_generation,
                mailbox_state,
                reset_required,
                state,
                workspace_generation,
            )) = row
            else {
                return Err(crate::core::errors::AppError::Conflict(
                    "address_not_owned".into(),
                ));
            };
            if row_owner.as_deref() != Some(owner)
                || row_generation != generation
                || workspace_generation != generation
            {
                return Err(crate::core::errors::AppError::Conflict(
                    "mailbox_generation_conflict".into(),
                ));
            }
            if state != "active" || mailbox_state != "active" || reset_required != 0 {
                return Err(crate::core::errors::AppError::Conflict(
                    "mailbox_quarantined".into(),
                ));
            }
        }
        (None, None) => {
            let owner_bound: i64 = tx.query_row(
                "SELECT CASE WHEN EXISTS (
                    SELECT 1 FROM aimail_client_addresses WHERE lower(address)=?1 AND owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM address_workspace_binding WHERE lower(email_address)=?1 AND owner_host_id IS NOT NULL
                 ) THEN 1 ELSE 0 END",
                params![normalized],
                |r| r.get(0),
            )?;
            if owner_bound != 0 {
                return Err(crate::core::errors::AppError::Conflict(
                    "legacy_ownerless_pc_data_present".into(),
                ));
            }
        }
        _ => {
            return Err(crate::core::errors::AppError::Forbidden(
                "mailbox_scope_invalid".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn require_owner_live_tx(
    tx: &rusqlite::Transaction<'_>,
    owner_host_id: Option<&str>,
) -> AppResult<()> {
    let Some(owner) = owner_host_id
        .map(str::trim)
        .filter(|owner| !owner.is_empty())
    else {
        return Ok(());
    };
    let fenced: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM host_retirements WHERE host_id = ?1",
            params![owner],
            |r| r.get(0),
        )
        .optional()?;
    if fenced.is_some() {
        return Err(crate::core::errors::AppError::Conflict(
            "host_retired".into(),
        ));
    }
    Ok(())
}

fn agent_state_row(r: &rusqlite::Row) -> rusqlite::Result<(String, String, String)> {
    Ok((
        r.get::<_, String>(0)?, // state_key
        r.get::<_, String>(1)?, // state_value
        r.get::<_, String>(2)?, // updated_at
    ))
}

impl Database {
    pub async fn agent_state_get(
        &self,
        agent_addr: &str,
        state_key: &str,
        owner_host_id: Option<&str>,
        generation: Option<i64>,
    ) -> AppResult<Option<(String, String)>> {
        let (agent_addr, state_key) = (agent_addr.to_string(), state_key.to_string());
        let (owner, generation) = (owner_host_id.map(str::to_string), generation);
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT state_key, state_value, updated_at FROM agent_state
                 WHERE agent_addr = ?1 AND state_key = ?2
                   AND ((owner_host_id = ?3 AND mailbox_generation = ?4)
                        OR (owner_host_id IS NULL AND ?3 IS NULL AND ?4 IS NULL))",
            )?;
            let mut rows = stmt.query_map(
                params![agent_addr, state_key, owner, generation],
                agent_state_row,
            )?;
            match rows.next() {
                Some(Ok((key, value, _))) => Ok(Some((key, value))),
                Some(Err(e)) => Err(e.into()),
                None => Ok(None),
            }
        })
        .await
    }

    pub async fn agent_state_put(
        &self,
        agent_addr: &str,
        state_key: &str,
        state_value: &str,
        owner_host_id: Option<&str>,
        generation: Option<i64>,
    ) -> AppResult<()> {
        let (agent_addr, state_key, state_value) = (
            agent_addr.to_string(),
            state_key.to_string(),
            state_value.to_string(),
        );
        let owner = owner_host_id.map(str::to_string);
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call_tx(move |tx| {
            require_pc_scope_tx(tx, &agent_addr, owner.as_deref(), generation)?;
            let existing: Option<Option<String>> = tx
                .query_row(
                    "SELECT owner_host_id FROM agent_state WHERE agent_addr = ?1 AND state_key = ?2",
                    params![agent_addr, state_key],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(existing_owner) = existing {
                if existing_owner != owner {
                    return Err(crate::core::errors::AppError::Conflict(
                        "legacy_ownerless_pc_data_present".into(),
                    ));
                }
            }
            tx.execute(
                "INSERT INTO agent_state
                    (agent_addr, state_key, state_value, created_at, updated_at,
                     owner_host_id, mailbox_generation)
                 VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6)
                 ON CONFLICT(agent_addr, state_key) DO UPDATE SET
                    state_value = excluded.state_value, updated_at = excluded.updated_at,
                    owner_host_id = excluded.owner_host_id,
                    mailbox_generation = excluded.mailbox_generation
                 WHERE agent_state.owner_host_id IS ?5
                   AND agent_state.mailbox_generation IS ?6",
                params![agent_addr, state_key, state_value, now, owner, generation],
            )?;
            Ok(())
        }).await
    }

    pub async fn agent_state_delete(
        &self,
        agent_addr: &str,
        state_key: &str,
        owner_host_id: Option<&str>,
        generation: Option<i64>,
    ) -> AppResult<()> {
        let (agent_addr, state_key) = (agent_addr.to_string(), state_key.to_string());
        let owner = owner_host_id.map(str::to_string);
        self.call_tx(move |tx| {
            require_pc_scope_tx(tx, &agent_addr, owner.as_deref(), generation)?;
            tx.execute(
                "DELETE FROM agent_state
                 WHERE agent_addr = ?1 AND state_key = ?2
                   AND ((owner_host_id = ?3 AND mailbox_generation = ?4)
                        OR (owner_host_id IS NULL AND ?3 IS NULL AND ?4 IS NULL))",
                params![agent_addr, state_key, owner, generation],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn insert_system_domain(
        &self,
        id: &str,
        system_id: &str,
        domain: &str,
        webhook_url: Option<&str>,
        webhook_secret: Option<&str>,
    ) -> AppResult<SystemDomainRecord> {
        let (id, system_id, domain) = (id.to_string(), system_id.to_string(), domain.to_string());
        let (webhook_url, webhook_secret) = (
            webhook_url.map(String::from),
            webhook_secret.map(String::from),
        );
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let domain_for_cache = domain.clone();
        let record = self.call(move |conn| {
            conn.execute(
                "INSERT INTO system_domains (id, system_id, domain_addr, webhook_url, webhook_secret, is_active, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?6)",
                params![id, system_id, domain, webhook_url, webhook_secret, now],
            )?;
            Ok(SystemDomainRecord {
                id, system_id, domain,
                webhook_url, webhook_secret,
                is_active: true, created_at: now.clone(), updated_at: now,
            })
        }).await?;
        // ── Invalidate domain cache ──
        // Without this, a prior cache-miss (None) would be served stale for up to 30s.
        if let Ok(mut cache) = self.domain_cache.write() {
            cache.remove(&domain_for_cache);
        }
        Ok(record)
    }

    /// Seed a config-provided bare domain only when absent. Never updates an
    /// existing row: the runtime domain API remains authoritative.
    pub async fn seed_system_domain_if_absent(
        &self,
        id: &str,
        system_id: &str,
        domain: &str,
        webhook_url: Option<&str>,
        webhook_secret: Option<&str>,
    ) -> AppResult<bool> {
        let (id, system_id, domain) = (id.to_string(), system_id.to_string(), domain.to_string());
        let (webhook_url, webhook_secret) = (
            webhook_url.map(String::from),
            webhook_secret.map(String::from),
        );
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let domain_for_cache = domain.clone();
        let inserted = self
            .call(move |conn| {
                let n = conn.execute(
                    "INSERT INTO system_domains
                       (id, system_id, domain_addr, webhook_url, webhook_secret, is_active, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?6)
                     ON CONFLICT(domain_addr) DO NOTHING",
                    params![id, system_id, domain, webhook_url, webhook_secret, now],
                )?;
                Ok(n > 0)
            })
            .await?;
        if inserted {
            if let Ok(mut cache) = self.domain_cache.write() {
                cache.remove(&domain_for_cache);
            }
        }
        Ok(inserted)
    }

    pub async fn get_system_domain(&self, id: &str) -> AppResult<Option<SystemDomainRecord>> {
        let id = id.to_string();
        self.call(move |conn| {
            let row = conn.query_row(
                "SELECT id, system_id, domain_addr, webhook_url, webhook_secret, is_active, created_at, updated_at FROM system_domains WHERE id = ?1",
                params![id],
                system_domain_row,
            ).optional()?;
            Ok(row)
        }).await
    }

    pub async fn get_system_domain_by_domain(
        &self,
        domain: &str,
    ) -> AppResult<Option<SystemDomainRecord>> {
        let domain = domain.to_string();
        self.call(move |conn| {
            let row = conn.query_row(
                "SELECT id, system_id, domain_addr, webhook_url, webhook_secret, is_active, created_at, updated_at FROM system_domains WHERE domain_addr = ?1",
                params![domain],
                system_domain_row,
            ).optional()?;
            Ok(row)
        }).await
    }

    /// Fetch an ACTIVE system-domain record by domain name.
    /// Used by webhook delivery resolution — deactivated domains must not
    /// receive email (AUDIT-1 P2-4).
    pub async fn get_active_system_domain_by_domain(
        &self,
        domain: &str,
    ) -> AppResult<Option<SystemDomainRecord>> {
        let domain = domain.to_string();
        self.call(move |conn| {
            let row = conn.query_row(
                "SELECT id, system_id, domain_addr, webhook_url, webhook_secret, is_active, created_at, updated_at FROM system_domains WHERE domain_addr = ?1 AND is_active = 1",
                params![domain],
                system_domain_row,
            ).optional()?;
            Ok(row)
        }).await
    }

    pub async fn list_system_domains(&self, system_id: &str) -> AppResult<Vec<SystemDomainRecord>> {
        let system_id = system_id.to_string();
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, system_id, domain_addr, webhook_url, webhook_secret, is_active, created_at, updated_at FROM system_domains WHERE system_id = ?1",
            )?;
            let rows = stmt.query_map(params![system_id], system_domain_row)?;
            let mut results = Vec::new();
            for row in rows { results.push(row?); }
            Ok(results)
        }).await
    }

    pub async fn update_system_domain(
        &self,
        id: &str,
        webhook_url: Option<&str>,
        webhook_secret: Option<&str>,
        is_active: Option<bool>,
    ) -> AppResult<Option<SystemDomainRecord>> {
        let (id, wu, ws) = (
            id.to_string(),
            webhook_url.map(String::from),
            webhook_secret.map(String::from),
        );
        let id_for_cache = id.clone();
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let updated = self.call(move |conn| {
            let affected = conn.execute(
                "UPDATE system_domains SET webhook_url = ?1, webhook_secret = ?2, is_active = COALESCE(?3, is_active), updated_at = ?4 WHERE id = ?5",
                params![wu, ws, is_active.map(|a| a as i32), now, id],
            )?;
            if affected == 0 { return Ok(None); }
            let updated = conn.query_row(
                "SELECT id, system_id, domain_addr, webhook_url, webhook_secret, is_active, created_at, updated_at FROM system_domains WHERE id = ?1",
                params![id],
                system_domain_row,
            )?;
            Ok(Some(updated))
        })
        .await?;
        // ── Invalidate domain cache ──
        // Without this, a previously cached positive lookup would keep serving
        // the pre-update record (old webhook / is_active) for up to the 30s
        // TTL — deactivations would not be visible to readers immediately.
        // Same shape as `delete_system_domain`: cache keys are the raw query
        // strings callers pass in, so match on the stored record id instead of
        // a possibly-differently-cased domain to stay format-agnostic.
        if updated.is_some() {
            if let Ok(mut cache) = self.domain_cache.write() {
                cache.retain(|_, (_, rec)| {
                    rec.as_ref().map(|r| r.id != id_for_cache).unwrap_or(true)
                });
            }
        }
        Ok(updated)
    }

    pub async fn delete_system_domain(&self, id: &str) -> AppResult<()> {
        let id = id.to_string();
        let id_for_cache = id.clone();
        self.call(move |conn| {
            conn.execute("DELETE FROM system_domains WHERE id = ?1", params![id])?;
            Ok(())
        })
        .await?;
        // Evict any cached copy of the deleted record. Cache keys are the raw
        // query strings callers pass in, so match on the stored id rather than
        // a possibly-differently-cased domain to be format-agnostic.
        if let Ok(mut cache) = self.domain_cache.write() {
            cache.retain(|_, (_, rec)| rec.as_ref().map(|r| r.id != id_for_cache).unwrap_or(true));
        }
        Ok(())
    }

    // NOTE: the per-domain webhook lookup lives in the storage layer that owns
    // the `systems` table, not in this module.

    /// Get a system domain record by domain name (uses cache).
    pub async fn get_system_domain_by_name(
        &self,
        domain: &str,
    ) -> AppResult<Option<SystemDomainRecord>> {
        // Check cache for positive hits only — never cache None
        // (security critical: domain deletions/creations must be visible immediately)
        {
            let cache = self
                .domain_cache
                .read()
                .map_err(|_| AppError::Internal("domain cache lock poisoned".into()))?;
            if let Some((ts, record)) = cache.get(domain) {
                if ts.elapsed() < std::time::Duration::from_secs(30) && record.is_some() {
                    return Ok(record.clone());
                }
            }
        }
        let result = self.get_system_domain_by_domain(domain).await?;
        // Cache positive hits only
        if result.is_some() {
            if let Ok(mut cache) = self.domain_cache.write() {
                let len = cache.len();
                if len > 1000 {
                    cache.retain(|_, (ts, _)| ts.elapsed() < std::time::Duration::from_secs(60));
                }
                cache.insert(domain.to_string(), (Instant::now(), result.clone()));
            }
        }
        Ok(result)
    }

    // ═══════════════════════════════════════════════════════════════════
    //  DOMAIN ADDR META — per-agent-address metadata
    // ═══════════════════════════════════════════════════════════════════

    /// Insert or replace an agent metadata row.
    pub async fn upsert_domain_addr_meta(
        &self,
        email: &str,
        system_id: &str,
        manager_address: Option<&str>,
        agent_signature: Option<&str>,
        agent_persona: Option<&str>,
    ) -> AppResult<DomainAddrMetaRecord> {
        let (email, system_id) = (email.to_lowercase(), system_id.to_string());
        let (ma, sig, persona) = (
            // D10: normalize manager_address to lowercase on write — manager
            // identity is compared case-insensitively (see is_manager), so the
            // stored form must not depend on how the client cased it.
            manager_address.unwrap_or("").trim().to_lowercase(),
            agent_signature.unwrap_or("").to_string(),
            agent_persona.unwrap_or("").to_string(),
        );
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO domain_addr_meta (email_address, system_id, manager_address, agent_signature, agent_persona, is_active, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?6)
                 ON CONFLICT(email_address) DO UPDATE SET
                   system_id = excluded.system_id,
                   manager_address = excluded.manager_address,
                   agent_signature = excluded.agent_signature,
                   agent_persona = excluded.agent_persona,
                   updated_at = excluded.updated_at",
                params![email, system_id, ma, sig, persona, now],
            )?;
            Ok(DomainAddrMetaRecord {
                email_address: email,
                system_id,
                manager_address: ma,
                agent_signature: sig,
                agent_persona: persona,
                is_active: true,
                created_at: now.clone(),
                updated_at: now,
                expires_at: None,
            })
        }).await
    }

    /// Create `domain_addr_meta` for a new address only; never overwrite an existing
    /// row. Used by new-domain registration after a system_domains row may have been
    /// deleted while the address metadata/binding/membership still exists (D-09).
    pub async fn insert_domain_addr_meta_if_absent(
        &self,
        email: &str,
        system_id: &str,
        manager_address: Option<&str>,
    ) -> AppResult<()> {
        let email = email.to_lowercase();
        let system_id = system_id.to_string();
        let manager = manager_address.unwrap_or("").trim().to_lowercase();
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO domain_addr_meta
                    (email_address, system_id, manager_address, agent_signature,
                     agent_persona, is_active, created_at, updated_at)
                 VALUES (?1, ?2, ?3, '', '', 1, ?4, ?4)
                 ON CONFLICT(email_address) DO NOTHING",
                params![email, system_id, manager, now],
            )?;
            Ok(())
        })
        .await
    }

    /// Manager-free profile update: writes only signature/persona (+updated_at) and
    /// returns the current row. A concurrent manager transfer can never be rolled back
    /// by a stale manager snapshot.
    pub async fn update_domain_addr_profile(
        &self,
        email: &str,
        agent_signature: &str,
        agent_persona: &str,
    ) -> AppResult<Option<DomainAddrMetaRecord>> {
        let email = email.to_lowercase();
        let agent_signature = agent_signature.to_string();
        let agent_persona = agent_persona.to_string();
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call_tx(move |tx| {
            let changed = tx.execute(
                "UPDATE domain_addr_meta
                 SET agent_signature = ?2, agent_persona = ?3, updated_at = ?4
                 WHERE email_address = ?1",
                params![email, agent_signature, agent_persona, now],
            )?;
            if changed == 0 {
                return Ok(None);
            }
            tx.query_row(
                "SELECT email_address, system_id, manager_address, agent_signature,
                        agent_persona, is_active, created_at, updated_at, expires_at
                 FROM domain_addr_meta WHERE email_address = ?1",
                params![email],
                domain_addr_meta_row,
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// Set the safety-officer (manager) landing point for an address-code
    /// activation, with the advanced gateway's exact semantics:
    ///   - first activation → the applicant is written;
    ///   - existing non-empty manager → **preserved** (self-service change is
    ///     not valid; changes go through the admin path only);
    ///   - agent_signature / agent_persona → never touched (welcome persona
    ///     chain values must survive re-activation).
    ///
    /// Returns the EFFECTIVE manager after the upsert (may differ from the
    /// passed applicant on renewal) — the value the activation response and
    /// the whitelist entry must use so the binding cannot diverge.
    pub async fn set_domain_addr_meta_manager(
        &self,
        email: &str,
        system_id: &str,
        manager: &str,
    ) -> AppResult<Option<String>> {
        let (email, system_id, manager) = (
            email.to_lowercase(),
            system_id.to_string(),
            manager.to_lowercase(),
        );
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO domain_addr_meta (email_address, system_id, manager_address, agent_signature, agent_persona, is_active, created_at, updated_at)
                 VALUES (?1, ?2, ?3, '', '', 1, ?4, ?4)
                 ON CONFLICT(email_address) DO UPDATE SET
                   manager_address = CASE WHEN domain_addr_meta.manager_address = ''
                                          THEN excluded.manager_address
                                          ELSE domain_addr_meta.manager_address END,
                   updated_at = excluded.updated_at",
                params![email, system_id, manager, now],
            )?;
            let effective: Option<String> = conn
                .query_row(
                    "SELECT manager_address FROM domain_addr_meta WHERE email_address = ?1",
                    params![email],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(effective.filter(|s: &String| !s.is_empty()))
        })
        .await
    }

    /// Unified address-activation meta write:
    ///   - first activation writes the applicant as manager; an existing
    ///     non-empty manager is preserved;
    ///   - signature/persona are never touched;
    ///   - expiry is set from the activation code's address validity (None
    ///     means permanent, clearing any previous lease).
    ///
    /// Returns the effective manager after the write. Callers only invoke
    /// this when there is an applicant or a validity to record.
    pub async fn apply_address_activation_meta(
        &self,
        email: &str,
        system_id: &str,
        applicant: Option<&str>,
        expires_at: Option<&str>,
    ) -> AppResult<String> {
        let email = email.to_lowercase();
        let system_id = system_id.to_string();
        let manager = applicant.unwrap_or("").trim().to_lowercase();
        let expires_at = expires_at.map(str::to_string);
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO domain_addr_meta (email_address, system_id, manager_address, agent_signature, agent_persona, is_active, created_at, updated_at, expires_at)
                 VALUES (?1, ?2, ?3, '', '', 1, ?4, ?4, ?5)
                 ON CONFLICT(email_address) DO UPDATE SET
                   manager_address = CASE WHEN domain_addr_meta.manager_address = ''
                                          THEN excluded.manager_address
                                          ELSE domain_addr_meta.manager_address END,
                   expires_at = excluded.expires_at,
                   updated_at = excluded.updated_at",
                params![email, system_id, manager, now, expires_at],
            )?;
            let effective: String = conn
                .query_row(
                    "SELECT manager_address FROM domain_addr_meta WHERE email_address = ?1",
                    params![email],
                    |row| row.get(0),
                )
                .optional()?
                .unwrap_or_default();
            Ok(effective)
        })
        .await
    }

    /// Per-address validity carried by an activation code (days; 0 = none).
    pub async fn get_activation_code_address_validity(&self, code_hash: &str) -> AppResult<i64> {
        let code_hash = code_hash.to_string();
        self.call(move |conn| {
            let value: Option<i64> = conn
                .query_row(
                    "SELECT address_validity_days FROM activation_codes WHERE code_hash = ?1",
                    params![code_hash],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(value.unwrap_or(0))
        })
        .await
    }

    /// Record how many days an address-code activation should grant. Base's
    /// public page leaves this at 0 (permanent); Advanced sets the shared
    /// domain's `validity_days` for its multi-tenant application.
    pub async fn set_activation_code_address_validity(
        &self,
        code_hash: &str,
        validity_days: i64,
    ) -> AppResult<()> {
        let code_hash = code_hash.to_string();
        self.call(move |conn| {
            conn.execute(
                "UPDATE activation_codes SET address_validity_days = ?1 WHERE code_hash = ?2",
                params![validity_days, code_hash],
            )?;
            Ok(())
        })
        .await
    }

    /// Get agent metadata by email address.
    pub async fn get_domain_addr_meta(
        &self,
        email: &str,
    ) -> AppResult<Option<DomainAddrMetaRecord>> {
        let email = email.to_lowercase();
        self.call(move |conn| {
            conn.query_row(
                "SELECT email_address, system_id, manager_address, agent_signature, agent_persona, is_active, created_at, updated_at, expires_at
                 FROM domain_addr_meta WHERE email_address = ?1",
                params![email],
                domain_addr_meta_row,
            ).optional().map_err(Into::into)
        }).await
    }

    /// List all agent metadata rows for a system.
    pub async fn list_domain_addr_meta_by_system(
        &self,
        system_id: &str,
    ) -> AppResult<Vec<DomainAddrMetaRecord>> {
        let system_id = system_id.to_string();
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT email_address, system_id, manager_address, agent_signature, agent_persona, is_active, created_at, updated_at, expires_at
                 FROM domain_addr_meta WHERE system_id = ?1",
            )?;
            let rows = stmt.query_map(params![system_id], domain_addr_meta_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }).await
    }

    /// Delete agent metadata by email address.
    pub async fn delete_domain_addr_meta(&self, email: &str) -> AppResult<()> {
        let email = email.to_lowercase();
        self.call(move |conn| {
            conn.execute(
                "DELETE FROM domain_addr_meta WHERE email_address = ?1",
                params![email],
            )?;
            Ok(())
        })
        .await
    }
}

#[derive(Debug, Clone)]
pub struct WhitelistRecord {
    pub id: i64,
    pub system_id: String,
    pub domain_addr: String,
    pub direction: String,
    pub value: String,
    pub description: Option<String>,
    pub is_active: bool,
    pub created_at: String,
    pub category: String,
    pub api_key_id: Option<i64>,
}

fn whitelist_row(r: &rusqlite::Row) -> rusqlite::Result<WhitelistRecord> {
    Ok(WhitelistRecord {
        id: r.get(0)?,
        system_id: r.get(1)?,
        domain_addr: r.get(2)?,
        direction: r.get(3)?,
        value: r.get(4)?,
        description: r.get(5)?,
        is_active: r.get::<_, i32>(6)? != 0,
        created_at: r.get(7)?,
        category: r.get(8)?,
        api_key_id: r.get(9)?,
    })
}

impl Database {
    #[allow(clippy::too_many_arguments)] // explicit parameter list is deliberate: internal constructor/handler API
    pub async fn insert_whitelist(
        &self,
        system_id: &str,
        domain_addr: &str,
        direction: &str,
        value: &str,
        category: &str,
        api_key_id: Option<i64>,
        description: Option<&str>,
    ) -> AppResult<WhitelistRecord> {
        debug!(
            operation = "insert_whitelist",
            system_id = %system_id,
            domain = %domain_addr,
            direction = %direction,
            value = %value,
            "Whitelist entry inserted"
        );
        let (system_id, domain_addr, direction, value) = (
            system_id.to_string(),
            domain_addr.to_string(),
            direction.to_string(),
            value.to_string(),
        );
        let category = category.to_string();
        let description = description.map(String::from);
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call_tx(move |tx| {
            let current_owner: Option<String> = tx
                .query_row(
                    "SELECT owner_host_id FROM aimail_client_addresses
                     WHERE lower(address)=lower(?1) AND owner_host_id IS NOT NULL",
                    params![domain_addr],
                    |r| r.get(0),
                )
                .optional()?;
            let (owner, generation): (Option<String>, Option<i64>) = if let Some(owner) = current_owner {
                let generation: i64 = tx.query_row(
                    "SELECT mailbox_generation FROM aimail_client_addresses
                     WHERE lower(address)=lower(?1)",
                    params![domain_addr],
                    |r| r.get(0),
                )?;
                (Some(owner), Some(generation))
            } else {
                (None, None)
            };
            require_owner_live_tx(tx, owner.as_deref())?;
            let existing: Option<Option<String>> = tx
                .query_row(
                    "SELECT owner_host_id FROM whitelists
                     WHERE system_id = ?1 AND domain_addr = ?2 AND value = ?3",
                    params![system_id, domain_addr, value],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(existing_owner) = existing {
                if existing_owner != owner {
                    return Err(crate::core::errors::AppError::Conflict(
                        "legacy_ownerless_pc_data_present".into(),
                    ));
                }
            }
            tx.execute(
                // Recreate = overwrite: direction is a one-of-three choice
                // (to/from/all) per (system_id, domain_addr, value), so a
                // later create with a different direction replaces the
                // existing rule (last write wins). AUDIT-1 P2-7 originally
                // froze direction on conflict, but that made a second
                // direction un-persistable (4.3c: 'to' row existed, 'from'
                // create hit the conflict and silently kept 'to').
                "INSERT INTO whitelists
                    (system_id, domain_addr, direction, value, description, is_active,
                     created_at, category, api_key_id, owner_host_id, mailbox_generation)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(system_id, domain_addr, value) DO UPDATE SET
                    direction=excluded.direction, is_active=1,
                    description=CASE WHEN excluded.description IS NOT NULL THEN excluded.description ELSE description END,
                    owner_host_id=excluded.owner_host_id,
                    mailbox_generation=excluded.mailbox_generation",
                params![system_id, domain_addr, direction, value, description, now, category, api_key_id, owner, generation],
            )?;
            let id: i64 = tx.query_row(
                "SELECT id FROM whitelists WHERE system_id=?1 AND domain_addr=?2 AND value=?3",
                params![system_id, domain_addr, value],
                |r| r.get(0),
            )?;
            Ok(WhitelistRecord {
                id, system_id, domain_addr, direction, value, description, is_active: true, created_at: now,
                category, api_key_id,
            })
        }).await
    }

    /// Create/replace a whitelist row bound to the request's pinned Profile owner generation.
    /// The scope check, owner-conflict check and upsert happen in one immediate transaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_whitelist_scoped(
        &self,
        system_id: &str,
        domain_addr: &str,
        direction: &str,
        value: &str,
        category: &str,
        api_key_id: Option<i64>,
        description: Option<&str>,
        owner_host_id: Option<&str>,
        generation: Option<i64>,
    ) -> AppResult<WhitelistRecord> {
        let (system_id, domain_addr, direction, value, category) = (
            system_id.to_string(),
            domain_addr.to_string(),
            direction.to_string(),
            value.to_string(),
            category.to_string(),
        );
        let description = description.map(String::from);
        let owner = owner_host_id.map(str::to_string);
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call_tx(move |tx| {
            require_pc_scope_tx(tx, &domain_addr, owner.as_deref(), generation)?;
            let existing: Option<Option<String>> = tx
                .query_row(
                    "SELECT owner_host_id FROM whitelists
                     WHERE system_id = ?1 AND domain_addr = ?2 AND value = ?3",
                    params![system_id, domain_addr, value],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(existing_owner) = existing {
                if existing_owner != owner {
                    return Err(crate::core::errors::AppError::Conflict(
                        "legacy_ownerless_pc_data_present".into(),
                    ));
                }
            }
            tx.execute(
                "INSERT INTO whitelists
                    (system_id, domain_addr, direction, value, description, is_active,
                     created_at, category, api_key_id, owner_host_id, mailbox_generation)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(system_id, domain_addr, value) DO UPDATE SET
                    direction=excluded.direction, is_active=1,
                    description=CASE WHEN excluded.description IS NOT NULL THEN excluded.description ELSE description END,
                    owner_host_id=excluded.owner_host_id,
                    mailbox_generation=excluded.mailbox_generation",
                params![
                    system_id,
                    domain_addr,
                    direction,
                    value,
                    description,
                    now,
                    category,
                    api_key_id,
                    owner,
                    generation
                ],
            )?;
            let id: i64 = tx.query_row(
                "SELECT id FROM whitelists WHERE system_id=?1 AND domain_addr=?2 AND value=?3",
                params![system_id, domain_addr, value],
                |r| r.get(0),
            )?;
            Ok(WhitelistRecord {
                id,
                system_id,
                domain_addr,
                direction,
                value,
                description,
                is_active: true,
                created_at: now,
                category,
                api_key_id,
            })
        })
        .await
    }

    pub async fn get_whitelist(
        &self,
        system_id: &str,
        domain_addr: &str,
        value: &str,
    ) -> AppResult<Option<WhitelistRecord>> {
        let (system_id, domain_addr, value) = (
            system_id.to_string(),
            domain_addr.to_string(),
            value.to_string(),
        );
        self.call(move |conn| {
            let row = conn.query_row(
                "SELECT id, system_id, domain_addr, direction, value, description, is_active, created_at, category, api_key_id FROM whitelists WHERE system_id = ?1 AND domain_addr = ?2 AND value = ?3 LIMIT 1",
                params![system_id, domain_addr, value],
                whitelist_row,
            ).optional()?;
            Ok(row)
        }).await
    }

    /// Look up a whitelist entry by its primary key ID (used for cache invalidation on delete).
    /// Scoped whitelist read for HostSession agent routes. Owner-bound requests see only
    /// rows pinned to their owner+generation; ownerless legacy sees only NULL-owner rows.
    pub async fn get_whitelist_by_id_scoped(
        &self,
        id: i64,
        owner_host_id: Option<&str>,
        generation: Option<i64>,
    ) -> AppResult<Option<WhitelistRecord>> {
        let owner = owner_host_id.map(str::to_string);
        self.call(move |conn| {
            let row = conn
                .query_row(
                    "SELECT id, system_id, domain_addr, direction, value, description,
                            is_active, created_at, category, api_key_id
                     FROM whitelists WHERE id = ?1
                       AND ((owner_host_id = ?2 AND mailbox_generation = ?3)
                            OR (owner_host_id IS NULL AND ?2 IS NULL AND ?3 IS NULL))",
                    params![id, owner, generation],
                    whitelist_row,
                )
                .optional()?;
            Ok(row)
        })
        .await
    }

    pub async fn get_whitelist_by_id(&self, id: i64) -> AppResult<Option<WhitelistRecord>> {
        self.call(move |conn| {
            let row = conn.query_row(
                "SELECT id, system_id, domain_addr, direction, value, description, is_active, created_at, category, api_key_id FROM whitelists WHERE id = ?1 LIMIT 1",
                params![id],
                whitelist_row,
            ).optional()?;
            Ok(row)
        }).await
    }

    pub async fn list_whitelists(&self, system_id: &str) -> AppResult<Vec<WhitelistRecord>> {
        let system_id = system_id.to_string();
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, system_id, domain_addr, direction, value, description, is_active, created_at, category, api_key_id FROM whitelists WHERE system_id = ?1",
            )?;
            let rows = stmt.query_map(params![system_id], whitelist_row)?;
            let mut results = Vec::new();
            for row in rows { results.push(row?); }
            Ok(results)
        }).await
    }

    pub async fn list_whitelists_scoped(
        &self,
        system_id: &str,
        owner_host_id: Option<&str>,
        generation: Option<i64>,
    ) -> AppResult<Vec<WhitelistRecord>> {
        let system_id = system_id.to_string();
        let owner = owner_host_id.map(str::to_string);
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, system_id, domain_addr, direction, value, description,
                        is_active, created_at, category, api_key_id
                 FROM whitelists WHERE system_id = ?1
                   AND ((owner_host_id = ?2 AND mailbox_generation = ?3)
                        OR (owner_host_id IS NULL AND ?2 IS NULL AND ?3 IS NULL))",
            )?;
            let rows = stmt.query_map(params![system_id, owner, generation], whitelist_row)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
        })
        .await
    }

    pub async fn update_whitelist(
        &self,
        id: i64,
        is_active: Option<bool>,
        direction: Option<String>,
    ) -> AppResult<Option<WhitelistRecord>> {
        debug!(
            operation = "update_whitelist",
            id = %id,
            is_active = ?is_active,
            direction = ?direction,
            "Whitelist entry updated"
        );
        self.call_tx(move |tx| {
            let current = tx.query_row(
                "SELECT id, system_id, domain_addr, direction, value, description, is_active, created_at, category, api_key_id FROM whitelists WHERE id = ?1",
                params![id],
                whitelist_row,
            ).optional()?;
            let mut record = match current { Some(r) => r, None => return Ok(None) };
            let owner: Option<String> = tx.query_row(
                "SELECT owner_host_id FROM whitelists WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )?;
            require_owner_live_tx(tx, owner.as_deref())?;
            if let Some(a) = is_active { record.is_active = a; }
            if let Some(ref d) = direction { record.direction = d.clone(); }
            tx.execute(
                "UPDATE whitelists SET is_active = ?1, direction = COALESCE(?2, direction) WHERE id = ?3",
                params![record.is_active as i32, direction, record.id],
            )?;
            Ok(Some(record))
        }).await
    }

    pub async fn update_whitelist_scoped(
        &self,
        id: i64,
        is_active: Option<bool>,
        direction: Option<String>,
        owner_host_id: Option<&str>,
        generation: Option<i64>,
    ) -> AppResult<Option<WhitelistRecord>> {
        let owner = owner_host_id.map(str::to_string);
        self.call_tx(move |tx| {
            let current = tx
                .query_row(
                    "SELECT id, system_id, domain_addr, direction, value, description,
                            is_active, created_at, category, api_key_id
                     FROM whitelists WHERE id = ?1
                       AND ((owner_host_id = ?2 AND mailbox_generation = ?3)
                            OR (owner_host_id IS NULL AND ?2 IS NULL AND ?3 IS NULL))",
                    params![id, owner, generation],
                    whitelist_row,
                )
                .optional()?;
            let mut record = match current {
                Some(r) => r,
                None => return Ok(None),
            };
            require_pc_scope_tx(tx, &record.domain_addr, owner.as_deref(), generation)?;
            if let Some(a) = is_active {
                record.is_active = a;
            }
            if let Some(ref d) = direction {
                record.direction = d.clone();
            }
            tx.execute(
                "UPDATE whitelists SET is_active = ?1, direction = COALESCE(?2, direction)
                 WHERE id = ?3",
                params![record.is_active as i32, direction, record.id],
            )?;
            Ok(Some(record))
        })
        .await
    }

    pub async fn delete_whitelist_scoped(
        &self,
        id: i64,
        owner_host_id: Option<&str>,
        generation: Option<i64>,
    ) -> AppResult<bool> {
        let owner = owner_host_id.map(str::to_string);
        self.call_tx(move |tx| {
            let domain_addr: Option<String> = tx
                .query_row(
                    "SELECT domain_addr FROM whitelists WHERE id=?1
                       AND ((owner_host_id = ?2 AND mailbox_generation = ?3)
                            OR (owner_host_id IS NULL AND ?2 IS NULL AND ?3 IS NULL))",
                    params![id, owner, generation],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(domain_addr) = domain_addr else {
                return Ok(false);
            };
            require_pc_scope_tx(tx, &domain_addr, owner.as_deref(), generation)?;
            let changed = tx.execute(
                "DELETE FROM whitelists WHERE id = ?1
                   AND ((owner_host_id = ?2 AND mailbox_generation = ?3)
                        OR (owner_host_id IS NULL AND ?2 IS NULL AND ?3 IS NULL))",
                params![id, owner, generation],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    pub async fn delete_whitelist(&self, id: i64) -> AppResult<()> {
        debug!(
            operation = "delete_whitelist",
            id = %id,
            "Whitelist entry deleted"
        );
        self.call_tx(move |tx| {
            let owner: Option<String> = tx
                .query_row(
                    "SELECT owner_host_id FROM whitelists WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            require_owner_live_tx(tx, owner.as_deref())?;
            tx.execute("DELETE FROM whitelists WHERE id = ?1", params![id])?;
            Ok(())
        })
        .await
    }

    /// Delete a whitelist entry by domain_addr and value (for manager commands).
    /// Returns Ok(()) even if no matching entry was found.
    pub async fn delete_whitelist_by_domain_and_value(
        &self,
        domain_addr: &str,
        value: &str,
    ) -> AppResult<()> {
        let (domain_addr, value) = (domain_addr.to_string(), value.to_string());
        self.call_tx(move |tx| {
            let owner: Option<String> = tx
                .query_row(
                    "SELECT owner_host_id FROM whitelists
                     WHERE domain_addr = ?1 AND value = ?2 LIMIT 1",
                    params![domain_addr, value],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            require_owner_live_tx(tx, owner.as_deref())?;
            tx.execute(
                "DELETE FROM whitelists WHERE domain_addr = ?1 AND value = ?2",
                params![domain_addr, value],
            )?;
            Ok(())
        })
        .await
    }

    /// Count whitelist entries for a specific api_key (agent scope).
    pub async fn count_whitelist_entries_by_api_key(
        &self,
        system_id: &str,
        api_key_id: i64,
    ) -> AppResult<i64> {
        let (system_id,) = (system_id.to_string(),);
        self.call(move |conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM whitelists WHERE system_id = ?1 AND api_key_id = ?2 AND category = 'agent'",
                params![system_id, api_key_id],
                |r| r.get(0),
            )?;
            Ok(count)
        }).await
    }

    /// Count agent-category whitelist rows for a DID-authenticated agent.
    /// DID principals have no API-key row, so ownership is keyed by the
    /// address itself (the H-01 replacement for `api_key_id`).
    pub async fn count_whitelist_entries_by_agent_email(
        &self,
        system_id: &str,
        email: &str,
    ) -> AppResult<i64> {
        let (system_id, email) = (system_id.to_string(), email.to_string());
        self.call(move |conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM whitelists WHERE system_id = ?1 AND category = 'agent' AND lower(domain_addr) = lower(?2)",
                params![system_id, email],
                |r| r.get(0),
            )?;
            Ok(count)
        })
        .await
    }

    /// P0: Count active whitelist entries for (system, domain, directions).
    /// Used to distinguish "empty whitelist = open" from "non-empty whitelist = restrictive".
    /// Pre-generated branches for 1-3 directions to avoid dynamic SQL allocation.
    pub async fn count_whitelist_entries(
        &self,
        system_id: &str,
        domain: &str,
        directions: &[&str],
    ) -> AppResult<i64> {
        let (system_id, domain) = (system_id.to_string(), domain.to_string());
        let dirs: Vec<String> = directions.iter().map(|d| d.to_string()).collect();
        self.call(move |conn| {
            let count: i64 = match dirs.len() {
                1 => conn.query_row(
                    "SELECT COUNT(*) FROM whitelists WHERE system_id=?1 AND domain_addr=?2 AND direction=?3 AND is_active=1",
                    params![system_id, domain, dirs[0]], |r| r.get(0),
                )?,
                2 => conn.query_row(
                    "SELECT COUNT(*) FROM whitelists WHERE system_id=?1 AND domain_addr=?2 AND direction IN (?3,?4) AND is_active=1",
                    params![system_id, domain, dirs[0], dirs[1]], |r| r.get(0),
                )?,
                _ => conn.query_row(
                    "SELECT COUNT(*) FROM whitelists WHERE system_id=?1 AND domain_addr=?2 AND direction IN (?3,?4,?5) AND is_active=1",
                    params![system_id, domain, dirs[0], dirs[1], dirs.get(2).cloned().unwrap_or_default()], |r| r.get(0),
                )?,
            };
            Ok(count)
        }).await
    }

    /// Check if a value is whitelisted for a given domain+system+direction.
    /// direction: "from" (sender check), "to" (recipient check), or "all" (both)
    ///
    /// Fetches all active wildcard patterns from the whitelist table and matches
    /// `value` against them using the in-memory `WhitelistCache`. When no active
    /// entries exist for the scope, the answer is **deny** (returns `false`).
    /// Whether `member_addr` is a member of the board `board_email`
    /// (board group whitelist, populated by invite notifications).
    pub async fn is_board_member(&self, board_email: &str, member_addr: &str) -> AppResult<bool> {
        let be = board_email.to_string();
        let ma = member_addr.to_string();
        self.call(move |conn| {
            let n: i64 = conn.query_row(
                "SELECT count(*) FROM board_whitelists WHERE board_email = ?1 AND member_addr = ?2",
                rusqlite::params![be, ma],
                |r| r.get(0),
            )?;
            Ok(n > 0)
        })
        .await
    }

    /// Replace the member list of a board (full sync from notification).
    pub async fn replace_board_members(
        &self,
        board_email: &str,
        members: &[String],
    ) -> AppResult<usize> {
        let be = board_email.to_string();
        let members: Vec<String> = members.to_vec();
        self.call(move |conn| {
            conn.execute("DELETE FROM board_whitelists WHERE board_email = ?1", [&be])?;
            let mut n = 0;
            for m in &members {
                n += conn.execute(
                    "INSERT OR IGNORE INTO board_whitelists (board_email, member_addr) VALUES (?1, ?2)",
                    rusqlite::params![be, m],
                )?;
            }
            Ok(n)
        })
        .await
    }

    pub async fn is_whitelisted(
        &self,
        system_id: &str,
        domain_addr: &str,
        value: &str,
        direction: &str,
    ) -> AppResult<bool> {
        let (system_id, domain_addr, value, direction) = (
            system_id.to_string(),
            domain_addr.to_string(),
            value.to_string(),
            direction.to_string(),
        );
        let cache = Arc::clone(&self.whitelist_cache);
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT value FROM whitelists \
                 WHERE system_id = ?1 AND domain_addr = ?2 \
                   AND (direction = ?3 OR direction = 'all') \
                   AND is_active = 1",
            )?;
            let patterns: Vec<String> = stmt
                .query_map(params![system_id, domain_addr, direction], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?;

            if patterns.is_empty() {
                return Ok(false);
            }
            Ok(is_whitelisted_wildcard(&patterns, &value, cache.as_ref()))
        })
        .await
    }

    pub async fn is_whitelisted_scoped(
        &self,
        system_id: &str,
        domain_addr: &str,
        value: &str,
        direction: &str,
        owner_host_id: Option<&str>,
        generation: Option<i64>,
    ) -> AppResult<bool> {
        let system_id = system_id.to_string();
        let domain_addr = domain_addr.to_string();
        let value = value.to_string();
        let direction = direction.to_string();
        let owner = owner_host_id.map(str::to_string);
        let cache = Arc::clone(&self.whitelist_cache);
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT value FROM whitelists
                 WHERE system_id = ?1 AND domain_addr = ?2
                   AND (direction = ?3 OR direction = 'all') AND is_active = 1
                   AND ((owner_host_id = ?4 AND mailbox_generation = ?5)
                        OR (owner_host_id IS NULL AND ?4 IS NULL AND ?5 IS NULL))",
            )?;
            let patterns: Vec<String> = stmt
                .query_map(
                    params![system_id, domain_addr, direction, owner, generation],
                    |r| r.get(0),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            if patterns.is_empty() {
                return Ok(false);
            }
            Ok(is_whitelisted_wildcard(&patterns, &value, cache.as_ref()))
        })
        .await
    }
}

#[derive(Debug, Clone)]
pub struct ApiKeyRecord {
    pub id: i64,
    pub system_id: String,
    pub email_address: String,
    pub key_hash: String,
    pub key_prefix: String,
    pub scopes: Vec<String>,
    pub is_active: bool,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub category: String,
    pub activation_code_hash: Option<String>,
    pub activation_expires_at: Option<String>,
    pub claimed_at: Option<String>,
}

/// Parameters for creating/rotating an API key. A struct keeps the two
/// storage/factory signatures under clippy's argument limit without allow.
pub struct ApiKeyParams<'a> {
    pub system_id: &'a str,
    pub email_address: &'a str,
    pub key_hash: &'a str,
    pub key_prefix: &'a str,
    pub scopes: &'a [String],
    pub expires_at: Option<&'a str>,
    pub category: &'a str,
}

impl<'a> ApiKeyParams<'a> {
    pub fn new(
        system_id: &'a str,
        email_address: &'a str,
        key_hash: &'a str,
        key_prefix: &'a str,
        scopes: &'a [String],
        expires_at: Option<&'a str>,
        category: &'a str,
    ) -> Self {
        Self {
            system_id,
            email_address,
            key_hash,
            key_prefix,
            scopes,
            expires_at,
            category,
        }
    }
}

impl Database {
    /// Bind an address to the local AimailClientId that activated it.
    pub async fn bind_aimail_client_address(
        &self,
        aimail_client_id: &str,
        address: &str,
        system_id: &str,
        host_id: &str,
    ) -> AppResult<()> {
        let id = aimail_client_id.trim().to_string();
        let addr = address.trim().to_lowercase();
        let sid = system_id.trim().to_string();
        let host_id = host_id.trim().to_string();
        // The address may be TRANSFERRED from another AimailClientId (upsert on the address PK), in
        // which case both groups' witness sets change.
        let previous_owner: Option<String> = self
            .call(move |conn| {
                let id_for_write = id.clone();
                let addr_for_read = addr.clone();
                let previous = conn
                    .query_row(
                        "SELECT aimail_client_id FROM aimail_client_addresses WHERE address = ?1",
                        params![addr_for_read],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?;
                conn.execute(
                    "INSERT INTO aimail_client_addresses (address, aimail_client_id, system_id, host_id)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(address) DO UPDATE SET
                       aimail_client_id = excluded.aimail_client_id,
                       system_id = excluded.system_id,
                       host_id = excluded.host_id",
                    params![addr, id_for_write, sid, host_id],
                )?;
                if let Some(previous_owner) = previous.as_deref() {
                    if previous_owner != id_for_write {
                        conn.execute(
                            "INSERT INTO aimail_client_transfers
                             (address, old_client_id, new_client_id, system_id, owner_host_id)
                             VALUES (?1, ?2, ?3, ?4,
                                (SELECT owner_host_id FROM address_workspace_binding
                                 WHERE lower(email_address)=lower(?1) LIMIT 1))",
                            params![addr, previous_owner, id_for_write, sid],
                        )?;
                    }
                }
                Ok(previous)
            })
            .await?;
        if let Some(prev) = previous_owner.as_deref() {
            if prev != aimail_client_id {
                self.invalidate_workspace_binding_witnesses(prev);
            }
        }
        // The group's witness set (membership + binding) changed: force the next pull
        // to read the authoritative rows.
        self.invalidate_workspace_binding_witnesses(aimail_client_id);
        Ok(())
    }

    /// Atomically move every member row of `old_client_id` to `new_client_id`.
    ///
    /// The transaction re-reads the old rows and rejects any membership change or duplicate new
    /// client membership; address DIDs, anchors, systems and pending mail are untouched.
    pub async fn rebind_aimail_client_addresses(
        &self,
        old_client_id: &str,
        new_client_id: &str,
        system_ids: &[String],
        membership_hash: &str,
        actor: &str,
        host_id: &str,
    ) -> AppResult<u64> {
        let old = old_client_id.trim().to_string();
        let new = new_client_id.trim().to_string();
        let mut wanted_systems: Vec<String> = system_ids
            .iter()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .collect();
        wanted_systems.sort();
        wanted_systems.dedup();
        let expected_hash = membership_hash.trim().to_string();
        let actor = actor.trim().to_string();
        let expected_host = host_id.trim().to_string();
        let old_for_cache = old.clone();
        let new_for_cache = new.clone();
        let moved = self
            .call_tx(move |tx| {
                let mut stmt = tx.prepare(
                    "SELECT address, system_id, host_id FROM aimail_client_addresses
                 WHERE aimail_client_id = ?1 ORDER BY address",
                )?;
                let rows: Vec<(String, String, String)> = stmt
                    .query_map(params![&old], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                if rows.is_empty() {
                    return Err(AppError::NotFound("old client has no members".to_string()));
                }
                if rows
                    .iter()
                    .any(|(_, _, row_host)| row_host != &expected_host)
                {
                    return Err(AppError::Conflict(
                        "host_id does not match the client membership".to_string(),
                    ));
                }
                let membership_rows: Vec<(String, String)> = rows
                    .iter()
                    .map(|(address, system_id, _)| (address.clone(), system_id.clone()))
                    .collect();
                if crate::core::client::membership_hash(&membership_rows) != expected_hash {
                    return Err(AppError::Conflict(
                        "membership hash no longer matches the client".to_string(),
                    ));
                }
                let actual_systems: Vec<String> = rows
                    .iter()
                    .map(|(_, system_id, _)| system_id.trim().to_string())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if actual_systems != wanted_systems {
                    return Err(AppError::Conflict(
                        "system_ids do not match the client membership".to_string(),
                    ));
                }
                let new_members: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM aimail_client_addresses WHERE aimail_client_id = ?1",
                    params![&new],
                    |r| r.get(0),
                )?;
                if new_members > 0 {
                    return Err(AppError::Conflict(
                        "new client already has members".to_string(),
                    ));
                }
                let moved = tx.execute(
                    "UPDATE aimail_client_addresses SET aimail_client_id = ?1
                 WHERE aimail_client_id = ?2",
                    params![&new, &old],
                )?;
                if moved != rows.len() {
                    return Err(AppError::Internal(
                        "client membership changed during rebind".to_string(),
                    ));
                }
                tx.execute(
                    "INSERT INTO aimail_client_rebinds
                 (old_client_id, new_client_id, system_ids, membership_hash, actor,
                  owner_host_id)
                 VALUES (?1, ?2, ?3, ?4, ?5,
                    (SELECT owner_host_id FROM address_workspace_binding
                     WHERE owner_host_id IS NOT NULL
                       AND lower(email_address) IN (
                           SELECT lower(address) FROM aimail_client_addresses
                           WHERE aimail_client_id = ?2
                       ) LIMIT 1))",
                    params![&old, &new, actual_systems.join(","), &expected_hash, &actor],
                )?;
                Ok(moved as u64)
            })
            .await?;
        // Both groups' witness sets changed ownership.
        self.invalidate_workspace_binding_witnesses(&old_for_cache);
        self.invalidate_workspace_binding_witnesses(&new_for_cache);
        Ok(moved)
    }

    /// Remove one member from a client. Address DID/anchor/API-key state is deliberately untouched.
    pub async fn leave_aimail_client_member(
        &self,
        aimail_client_id: &str,
        address: &str,
        system_id: &str,
        actor: &str,
    ) -> AppResult<bool> {
        let client = aimail_client_id.trim().to_string();
        let address = address.trim().to_lowercase();
        let system_id = system_id.trim().to_string();
        let actor = actor.trim().to_string();
        let removed = self
            .call_tx(move |tx| {
                let changed = tx.execute(
                    "DELETE FROM aimail_client_addresses
                     WHERE aimail_client_id = ?1 AND address = ?2 AND system_id = ?3",
                    params![&client, &address, &system_id],
                )?;
                if changed > 0 {
                    tx.execute(
                        "INSERT INTO aimail_client_leaves
                         (aimail_client_id, address, system_id, actor, owner_host_id)
                         VALUES (?1, ?2, ?3, ?4,
                            (SELECT owner_host_id FROM address_workspace_binding
                             WHERE lower(email_address)=lower(?2) LIMIT 1))",
                        params![&client, &address, &system_id, &actor],
                    )?;
                }
                Ok(changed > 0)
            })
            .await?;
        if removed {
            self.invalidate_workspace_binding_witnesses(aimail_client_id);
        }
        Ok(removed)
    }

    /// Remove the ASID ownership row for an address once its LAST active
    /// agent key is gone. Re-activation by another instance still upserts the
    /// row; this only cleans up after deregistration so a deleted address can
    /// never keep receiving aggregate deliveries.
    pub async fn remove_aimail_client_address_if_unowned(
        &self,
        system_id: &str,
        address: &str,
    ) -> AppResult<bool> {
        let sid = system_id.trim().to_string();
        let addr = address.trim().to_lowercase();
        let removed_owner: Option<String> = self
            .call(move |conn| {
                let owner = conn
                    .query_row(
                        "SELECT aimail_client_id FROM aimail_client_addresses
                         WHERE system_id = ?1 AND address = ?2",
                        params![&sid, &addr],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?;
                let n = conn.execute(
                    "DELETE FROM aimail_client_addresses
                     WHERE system_id = ?1 AND address = ?2
                       AND NOT EXISTS (
                         SELECT 1 FROM api_keys
                         WHERE system_id = ?1 AND domain_addr = ?2
                           AND category = 'agent' AND is_active = 1
                       )",
                    params![sid, addr],
                )?;
                Ok(if n > 0 { owner } else { None })
            })
            .await?;
        if let Some(asid) = removed_owner.as_ref() {
            self.invalidate_workspace_binding_witnesses(asid);
        }
        Ok(removed_owner.is_some())
    }

    /// Addresses owned by one AimailClientId on this gateway.
    pub async fn list_aimail_client_addresses(
        &self,
        aimail_client_id: &str,
    ) -> AppResult<Vec<(String, String)>> {
        let id = aimail_client_id.trim().to_string();
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT address, system_id FROM aimail_client_addresses
                 WHERE aimail_client_id = ?1 ORDER BY address",
            )?;
            let rows = stmt.query_map(params![id], |r| Ok((r.get(0)?, r.get(1)?)))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }
    /// The anchor id already registered for one `(did, address)` pair (idempotent issuance).
    pub async fn get_did_binding(&self, did: &str, address: &str) -> AppResult<Option<String>> {
        let did = did.to_string();
        let address = address.to_lowercase();
        self.call(move |conn| {
            conn.query_row(
                "SELECT anchor_id FROM did_bindings WHERE did = ?1 AND address = ?2",
                params![did, address],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// Binding purpose + anchor id for a DID/address pair.
    pub async fn get_did_binding_purpose(
        &self,
        did: &str,
        address: &str,
    ) -> AppResult<Option<(String, String)>> {
        let did = did.to_string();
        let address = address.to_lowercase();
        self.call(move |conn| {
            conn.query_row(
                "SELECT purpose, anchor_id FROM did_bindings
                 WHERE did = ?1 AND address = ?2 AND active = 1",
                params![did, address],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// All bindings for an address and purpose, primary first then newest.
    pub async fn list_did_bindings(
        &self,
        address: &str,
        purpose: &str,
    ) -> AppResult<Vec<DidBindingRow>> {
        let address = address.to_lowercase();
        let purpose = purpose.to_string();
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT did, anchor_id, purpose, is_primary, active
                 FROM did_bindings WHERE address = ?1 AND purpose = ?2
                 ORDER BY is_primary DESC, created_at DESC, did",
            )?;
            let rows = stmt.query_map(params![address, purpose], |row| {
                Ok(DidBindingRow {
                    did: row.get(0)?,
                    anchor_id: row.get(1)?,
                    purpose: row.get(2)?,
                    is_primary: row.get::<_, i64>(3)? != 0,
                    active: row.get::<_, i64>(4)? != 0,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
        })
        .await
    }

    /// The primary active binding for an address/purpose.
    pub async fn get_primary_did_binding(
        &self,
        address: &str,
        purpose: &str,
    ) -> AppResult<Option<(String, String)>> {
        let address = address.to_lowercase();
        let purpose = purpose.to_string();
        self.call(move |conn| {
            conn.query_row(
                "SELECT did, anchor_id FROM did_bindings
                 WHERE address = ?1 AND purpose = ?2 AND active = 1 AND is_primary = 1
                 ORDER BY created_at DESC LIMIT 1",
                params![address, purpose],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// Make one binding the sole primary for its address/purpose.
    pub async fn set_primary_did_binding(
        &self,
        address: &str,
        purpose: &str,
        did: &str,
    ) -> AppResult<bool> {
        let address = address.to_lowercase();
        let purpose = purpose.to_string();
        let did = did.to_string();
        self.call(move |conn| {
            let tx = conn.unchecked_transaction()?;
            let exists: i64 = tx.query_row(
                "SELECT COUNT(*) FROM did_bindings
                 WHERE did = ?1 AND address = ?2 AND purpose = ?3 AND active = 1",
                params![did, address, purpose],
                |row| row.get(0),
            )?;
            if exists == 0 {
                return Ok(false);
            }
            tx.execute(
                "UPDATE did_bindings SET is_primary = 0 WHERE address = ?1 AND purpose = ?2",
                params![address, purpose],
            )?;
            tx.execute(
                "UPDATE did_bindings SET is_primary = 1
                 WHERE did = ?1 AND address = ?2 AND purpose = ?3",
                params![did, address, purpose],
            )?;
            tx.commit()?;
            Ok(true)
        })
        .await
    }

    /// Soft-revoke one binding and clear its primary bit.
    /// Replace the anchor id of one active binding (EmailBinding renewal).
    pub async fn update_did_binding_anchor(
        &self,
        did: &str,
        address: &str,
        purpose: &str,
        anchor_id: &str,
    ) -> AppResult<bool> {
        let did = did.to_string();
        let address = address.to_lowercase();
        let purpose = purpose.to_string();
        let anchor_id = anchor_id.to_string();
        self.call_tx(move |tx| {
            let owner: Option<String> = tx
                .query_row(
                    "SELECT owner_host_id FROM did_bindings
                     WHERE did = ?1 AND address = ?2 AND purpose = ?3 AND active = 1",
                    params![did, address, purpose],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            require_owner_live_tx(tx, owner.as_deref())?;
            let old_anchor: Option<String> = tx
                .query_row(
                    "SELECT anchor_id FROM did_bindings
                     WHERE did = ?1 AND address = ?2 AND purpose = ?3 AND active = 1",
                    params![did, address, purpose],
                    |r| r.get(0),
                )
                .optional()?;
            let changed = tx.execute(
                "UPDATE did_bindings SET anchor_id = ?4
                 WHERE did = ?1 AND address = ?2 AND purpose = ?3 AND active = 1",
                params![did, address, purpose, anchor_id],
            )?;
            if changed > 0 {
                if let Some(old) = old_anchor {
                    tx.execute(
                        "UPDATE email_binding_references
                         SET state = 'revoked', revoked_at = COALESCE(revoked_at, CAST(strftime('%s','now') AS INTEGER)),
                             updated_at = CAST(strftime('%s','now') AS INTEGER)
                         WHERE anchor_id = ?1 AND state = 'active'",
                        params![old],
                    )?;
                }
                tx.execute(
                    "INSERT OR IGNORE INTO email_binding_references
                        (anchor_id, address, owner_host_id, binding_kind, vc_hash, valid_until,
                         state, revoked_at, created_at, updated_at)
                     SELECT anchor_id, address, owner_host_id, binding_kind, NULL, NULL,
                            'active', NULL, CAST(strftime('%s','now') AS INTEGER),
                            CAST(strftime('%s','now') AS INTEGER)
                     FROM did_bindings WHERE anchor_id = ?1 AND active = 1",
                    params![anchor_id],
                )?;
            }
            Ok(changed > 0)
        })
        .await
    }

    pub async fn revoke_did_binding(
        &self,
        did: &str,
        address: &str,
        purpose: &str,
    ) -> AppResult<bool> {
        let did = did.to_string();
        let address = address.to_lowercase();
        let purpose = purpose.to_string();
        self.call_tx(move |tx| {
            let owner: Option<String> = tx
                .query_row(
                    "SELECT owner_host_id FROM did_bindings
                     WHERE did = ?1 AND address = ?2 AND purpose = ?3 AND active = 1",
                    params![did, address, purpose],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            require_owner_live_tx(tx, owner.as_deref())?;
            let changed = tx.execute(
                "UPDATE did_bindings
                 SET active = 0, is_primary = 0, revoked_at = datetime('now')
                 WHERE did = ?1 AND address = ?2 AND purpose = ?3 AND active = 1",
                params![did, address, purpose],
            )?;
            if changed > 0 {
                // Keep the "one primary per address/purpose" invariant: promote the newest
                // active row when the primary was the one revoked.
                let primary: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM did_bindings
                     WHERE address = ?1 AND purpose = ?2 AND active = 1 AND is_primary = 1",
                    params![address, purpose],
                    |row| row.get(0),
                )?;
                if primary == 0 {
                    tx.execute(
                        "UPDATE did_bindings SET is_primary = 1
                         WHERE did = (
                            SELECT did FROM did_bindings
                            WHERE address = ?1 AND purpose = ?2 AND active = 1
                            ORDER BY created_at DESC, did DESC LIMIT 1
                         )",
                        params![address, purpose],
                    )?;
                }
            }
            Ok(changed > 0)
        })
        .await
    }

    /// Append one DomainControl audit event.
    pub async fn record_domain_control_event(
        &self,
        domain: &str,
        event: &str,
        anchor_id: Option<&str>,
        detail: Option<&str>,
    ) -> AppResult<()> {
        let domain = domain.to_string();
        let event = event.to_string();
        let anchor_id = anchor_id.map(str::to_string);
        let detail = detail.map(str::to_string);
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO domain_control_events (domain, event, anchor_id, detail)
                 VALUES (?1, ?2, ?3, ?4)",
                params![domain, event, anchor_id, detail],
            )?;
            Ok(())
        })
        .await
    }

    /// Recent DomainControl audit events for a domain, newest first.
    pub async fn list_domain_control_events(
        &self,
        domain: &str,
        limit: usize,
    ) -> AppResult<Vec<DomainControlEventRow>> {
        let domain = domain.to_string();
        let limit = limit as i64;
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, domain, event, anchor_id, detail, created_at
                 FROM domain_control_events WHERE domain = ?1
                 ORDER BY id DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![domain, limit], |row| {
                Ok(DomainControlEventRow {
                    id: row.get(0)?,
                    domain: row.get(1)?,
                    event: row.get(2)?,
                    anchor_id: row.get(3)?,
                    detail: row.get(4)?,
                    created_at: row.get(5)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
        })
        .await
    }

    /// Persist/update a local DomainControl anchor/TXT row.
    pub async fn upsert_domain_control(
        &self,
        domain: &str,
        anchor_id: &str,
        txt_name: &str,
        txt_value: &str,
        valid_until: Option<i64>,
    ) -> AppResult<()> {
        let domain = domain.to_string();
        let anchor_id = anchor_id.to_string();
        let txt_name = txt_name.to_string();
        let txt_value = txt_value.to_string();
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO domain_control_anchors
                    (domain, anchor_id, txt_name, txt_value, state, valid_until)
                 VALUES (?1, ?2, ?3, ?4, 'pending', ?5)
                 ON CONFLICT(domain) DO UPDATE SET
                    anchor_id = excluded.anchor_id,
                    txt_name = excluded.txt_name,
                    txt_value = excluded.txt_value,
                    state = 'pending',
                    valid_until = excluded.valid_until",
                params![domain, anchor_id, txt_name, txt_value, valid_until],
            )?;
            Ok(())
        })
        .await
    }

    /// Read local DomainControl state.
    pub async fn get_domain_control(&self, domain: &str) -> AppResult<Option<DomainControlRow>> {
        let domain = domain.to_string();
        self.call(move |conn| {
            conn.query_row(
                "SELECT domain, anchor_id, txt_name, txt_value, state, verified_at,
                        last_checked_at, last_error, valid_until
                 FROM domain_control_anchors WHERE domain = ?1",
                params![domain],
                |row| {
                    Ok(DomainControlRow {
                        domain: row.get(0)?,
                        anchor_id: row.get(1)?,
                        txt_name: row.get(2)?,
                        txt_value: row.get(3)?,
                        state: row.get(4)?,
                        verified_at: row.get(5)?,
                        last_checked_at: row.get(6)?,
                        last_error: row.get(7)?,
                        valid_until: row.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// Mark a DomainControl anchor as revoked locally.
    pub async fn revoke_domain_control(&self, domain: &str) -> AppResult<bool> {
        let domain = domain.to_string();
        self.call(move |conn| {
            let changed = conn.execute(
                "UPDATE domain_control_anchors
                 SET state = 'revoked', last_checked_at = datetime('now'),
                     last_error = 'revoked'
                 WHERE domain = ?1",
                params![domain],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    /// Mark a DomainControl check result.
    pub async fn set_domain_control_state(
        &self,
        domain: &str,
        verified: bool,
        error: Option<&str>,
    ) -> AppResult<()> {
        let domain = domain.to_string();
        let error = error.map(str::to_string);
        self.call(move |conn| {
            conn.execute(
                "UPDATE domain_control_anchors
                 SET state = CASE WHEN ?2 THEN 'verified' ELSE 'failed' END,
                     verified_at = CASE WHEN ?2 THEN datetime('now') ELSE verified_at END,
                     last_checked_at = datetime('now'),
                     last_error = ?3
                 WHERE domain = ?1",
                params![domain, verified, error],
            )?;
            Ok(())
        })
        .await
    }

    /// Atomically consume a DID nonce; returns false when it was already present.
    pub async fn consume_did_nonce(
        &self,
        did: &str,
        nonce: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> AppResult<bool> {
        let did = did.to_string();
        let nonce = nonce.to_string();
        let now_ms = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let expires_at = now_ms.saturating_add(i64::try_from(ttl_ms).unwrap_or(i64::MAX));
        self.call(move |conn| {
            conn.execute(
                "DELETE FROM did_nonces WHERE expires_at <= ?1",
                params![now_ms],
            )?;
            let inserted = conn.execute(
                "INSERT OR IGNORE INTO did_nonces (did, nonce, expires_at) VALUES (?1, ?2, ?3)",
                params![did, nonce, expires_at],
            )?;
            Ok(inserted == 1)
        })
        .await
    }

    /// Register one binding. Idempotent: an existing pair keeps its anchor.
    pub async fn insert_did_binding(
        &self,
        did: &str,
        address: &str,
        purpose: &str,
        anchor_id: &str,
    ) -> AppResult<()> {
        let did = did.to_string();
        let address = address.to_lowercase();
        let purpose = purpose.to_string();
        let anchor_id = anchor_id.to_string();
        self.call_tx(move |tx| {
            let owner: Option<String> = tx
                .query_row(
                    "SELECT owner_host_id FROM aimail_client_addresses
                     WHERE lower(address)=lower(?1) AND owner_host_id IS NOT NULL",
                    params![address],
                    |r| r.get(0),
                )
                .optional()?;
            require_owner_live_tx(tx, owner.as_deref())?;
            tx.execute(
                "INSERT INTO did_bindings (did, address, purpose, anchor_id, is_primary, active,
                                           owner_host_id, binding_kind)
                 VALUES (
                    ?1, ?2, ?3, ?4,
                    CASE WHEN EXISTS (
                        SELECT 1 FROM did_bindings
                        WHERE address = ?2 AND purpose = ?3 AND active = 1 AND is_primary = 1
                    ) THEN 0 ELSE 1 END,
                    1,
                    (SELECT a.owner_host_id FROM aimail_client_addresses a
                     WHERE lower(a.address)=lower(?2) LIMIT 1),
                    CASE WHEN EXISTS (
                        SELECT 1 FROM aimail_client_addresses a
                        WHERE lower(a.address)=lower(?2) AND a.owner_host_id IS NOT NULL
                    ) THEN 'internal_client' ELSE 'gateway_service' END
                 )
                 ON CONFLICT(did, address) DO NOTHING",
                params![did, address, purpose, anchor_id],
            )?;
            // Keep the retirement cleanup ledger in step with every internal EmailBinding
            // anchor. The DID row remains authoritative; this table lets cleanup enumerate
            // anchors by owner even after a DID rotates.
            tx.execute(
                "INSERT OR IGNORE INTO email_binding_references
                    (anchor_id, address, owner_host_id, binding_kind, vc_hash, valid_until,
                     state, revoked_at, created_at, updated_at)
                 SELECT anchor_id, address, owner_host_id, binding_kind, NULL, NULL,
                        'active', NULL, CAST(strftime('%s','now') AS INTEGER),
                        CAST(strftime('%s','now') AS INTEGER)
                 FROM did_bindings
                 WHERE anchor_id = ?1 AND active = 1",
                params![anchor_id],
            )?;
            Ok(())
        })
        .await
    }

    /// Which local agent instance owns this address (`None` = not bound anywhere).
    ///
    /// One primary-key lookup on `aimail_client_addresses`; the ingest path uses it to wake the
    /// AGGREGATE stream that can actually serve the mail (per-address notifier keys cannot).
    pub async fn aimail_client_id_for_address(&self, address: &str) -> AppResult<Option<String>> {
        let addr = address.trim().to_lowercase();
        if addr.is_empty() {
            return Ok(None);
        }
        self.call(move |conn| {
            let asid = conn
                .query_row(
                    "SELECT aimail_client_id FROM aimail_client_addresses WHERE address = ?1",
                    params![addr],
                    |r| r.get::<_, String>(0),
                )
                .optional()?;
            Ok(asid)
        })
        .await
    }

    /// Cached view of [`Self::list_aimail_client_address_witnesses`] — the pull hot path.
    ///
    /// A hit costs one `RwLock` read + an `Arc` clone (no pool, no query); a miss costs one
    /// indexed statement on the blocking pool and stores the result. Every writer that changes
    /// membership or a binding invalidates the affected group.
    pub async fn aimail_client_address_witnesses_cached(
        &self,
        aimail_client_id: &str,
    ) -> AppResult<WorkspaceBindingWitnesses> {
        let key = aimail_client_id.trim().to_string();
        if let Ok(cache) = self.workspace_binding_cache.read() {
            if let Some((_, hit)) = cache.get(&key) {
                return Ok(hit.clone());
            }
        }
        let generation_before = self
            .workspace_binding_cache_generation
            .load(Ordering::SeqCst);
        let rows = Arc::new(self.list_aimail_client_address_witnesses(&key).await?);
        self.workspace_binding_cache_store_if_generation(key, rows.clone(), generation_before);
        Ok(rows)
    }

    /// Store one group's witnesses, evicting the OLDEST insertion when the map is at capacity.
    ///
    /// Refuses to store when any invalidation happened after the miss started reading:
    /// otherwise a stale witness set could be re-inserted permanently after the writer
    /// already removed the key.
    fn workspace_binding_cache_store_if_generation(
        &self,
        key: String,
        rows: WorkspaceBindingWitnesses,
        generation_before: u64,
    ) {
        let seq = self
            .workspace_binding_cache_seq
            .fetch_add(1, Ordering::Relaxed);
        let Ok(mut cache) = self.workspace_binding_cache.write() else {
            return;
        };
        if self
            .workspace_binding_cache_generation
            .load(Ordering::SeqCst)
            != generation_before
        {
            return;
        }
        if cache.len() >= WORKSPACE_BINDING_CACHE_MAX && !cache.contains_key(&key) {
            let oldest = cache
                .iter()
                .min_by_key(|(_, (seq, _))| *seq)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                cache.remove(&oldest);
            }
        }
        cache.insert(key, (seq, rows));
    }

    /// Drop one group's cached witness set so the next pull re-reads the DB.
    pub fn invalidate_workspace_binding_witnesses(&self, aimail_client_id: &str) {
        self.workspace_binding_cache_generation
            .fetch_add(1, Ordering::SeqCst);
        if let Ok(mut cache) = self.workspace_binding_cache.write() {
            cache.remove(aimail_client_id.trim());
        }
    }

    /// Every address of an AimailClientId with its membership host_id and the current
    /// `address_workspace_binding` row (if any). One statement: this runs on every pull.
    pub async fn list_aimail_client_address_witnesses(
        &self,
        aimail_client_id: &str,
    ) -> AppResult<Vec<WorkspaceBindingWitness>> {
        let id = aimail_client_id.trim().to_string();
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT a.address, a.host_id, b.workspace_binding, b.state,
                        b.holder_host_id, b.valid_until
                 FROM aimail_client_addresses a
                 LEFT JOIN address_workspace_binding b ON b.email_address = lower(a.address)
                 WHERE a.aimail_client_id = ?1 ORDER BY a.address",
            )?;
            let rows = stmt.query_map(params![id], |r| {
                Ok(WorkspaceBindingWitness {
                    address: r.get(0)?,
                    host_id: r.get(1)?,
                    workspace_binding: r.get(2)?,
                    binding_state: r.get(3)?,
                    holder_host_id: r.get(4)?,
                    valid_until: r.get(5)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
        })
        .await
    }

    /// The current `address_workspace_binding` row for one address.
    pub async fn get_address_workspace_binding(
        &self,
        email: &str,
    ) -> AppResult<Option<AddressWorkspaceBindingRecord>> {
        let email = email.trim().to_lowercase();
        self.call(move |conn| {
            conn.query_row(
                "SELECT email_address, system_id, holder_host_id, workspace_binding,
                        mapping_version, state, valid_until, welcome_state, welcome_at,
                        created_at, updated_at, unbound_at, welcome_ready, welcome_lease_until
                 FROM address_workspace_binding WHERE email_address = ?1",
                params![email],
                address_workspace_binding_row,
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// Is this address's workspace binding active *and* unexpired right now?
    pub async fn is_workspace_binding_active(
        &self,
        email: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> AppResult<bool> {
        Ok(self
            .get_address_workspace_binding(email)
            .await?
            .is_some_and(|row| row.is_active_at(now)))
    }

    /// Commit an Address HostBinding authority record.
    ///
    /// The active AddressWorkspaceBinding is re-checked in the same transaction. A `valid_until`
    /// mismatch with the current address binding is a stale conflict. Other active HostBindings
    /// for the address are revoked; a previously revoked claims hash can never be revived.
    pub async fn commit_address_host_binding(
        &self,
        binding_hash: &str,
        email: &str,
        host_id: &str,
        issuer_did: &str,
        claims_json: &str,
        valid_until: Option<i64>,
    ) -> AppResult<AddressHostBindingRecord> {
        let binding_hash = binding_hash.trim().to_string();
        let email = email.trim().to_lowercase();
        let host_id = host_id.trim().to_string();
        let issuer_did = issuer_did.trim().to_string();
        let claims_json = claims_json.to_string();
        let now = now_rfc3339();
        let now_utc = chrono::Utc::now();
        self.call_tx(move |tx| {
            require_owner_live_tx(tx, Some(&host_id))?;
            let owner: Option<String> = tx
                .query_row(
                    "SELECT owner_host_id FROM address_workspace_binding
                     WHERE email_address = ?1",
                    params![email],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            require_owner_live_tx(tx, owner.as_deref())?;
            let workspace = tx
                .query_row(
                    "SELECT email_address, system_id, holder_host_id, workspace_binding,
                            mapping_version, state, valid_until, welcome_state, welcome_at,
                            created_at, updated_at, unbound_at, welcome_ready, welcome_lease_until
                     FROM address_workspace_binding WHERE email_address = ?1",
                    params![email],
                    address_workspace_binding_row,
                )
                .optional()?;
            let Some(workspace) = workspace else {
                return Err(AppError::Conflict(
                    "address_host_binding_no_active_address".to_string(),
                ));
            };
            if !workspace.is_active_at(now_utc) {
                return Err(AppError::Conflict(
                    "address_host_binding_no_active_address".to_string(),
                ));
            }
            if workspace.holder_host_id != host_id {
                return Err(AppError::Conflict(
                    "address_host_binding_host_mismatch".to_string(),
                ));
            }
            if workspace_binding_valid_until_epoch(workspace.valid_until.as_deref())? != valid_until
            {
                return Err(AppError::Conflict("address_host_binding_stale".to_string()));
            }

            let existing = tx
                .query_row(
                    "SELECT binding_hash, email_address, host_id, issuer_did, claims_json,
                            valid_until, state, created_at, updated_at, revoked_at
                     FROM address_host_bindings WHERE binding_hash = ?1",
                    params![binding_hash],
                    address_host_binding_row,
                )
                .optional()?;
            if let Some(existing) = existing.as_ref() {
                if existing.state == "revoked" {
                    return Err(AppError::Conflict(
                        "address_host_binding_revoked".to_string(),
                    ));
                }
                if existing.email_address != email || existing.host_id != host_id {
                    return Err(AppError::Conflict(
                        "address_host_binding_conflict".to_string(),
                    ));
                }
            }
            tx.execute(
                "UPDATE address_host_bindings
                 SET state = 'revoked', revoked_at = ?2, updated_at = ?2
                 WHERE email_address = ?1 AND state = 'active' AND binding_hash <> ?3",
                params![email, now, binding_hash],
            )?;
            if existing.is_some() {
                tx.execute(
                    "UPDATE address_host_bindings
                     SET issuer_did = ?2, claims_json = ?3, valid_until = ?4,
                         state = 'active', updated_at = ?5, revoked_at = NULL
                     WHERE binding_hash = ?1",
                    params![binding_hash, issuer_did, claims_json, valid_until, now],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO address_host_bindings
                        (binding_hash, email_address, host_id, issuer_did, claims_json,
                         valid_until, state, created_at, updated_at, revoked_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?7, NULL)",
                    params![
                        binding_hash,
                        email,
                        host_id,
                        issuer_did,
                        claims_json,
                        valid_until,
                        now
                    ],
                )?;
            }
            let record = tx.query_row(
                "SELECT binding_hash, email_address, host_id, issuer_did, claims_json,
                        valid_until, state, created_at, updated_at, revoked_at
                 FROM address_host_bindings WHERE binding_hash = ?1",
                params![binding_hash],
                address_host_binding_row,
            )?;
            Ok(record)
        })
        .await
    }

    /// Current owner+generation for one address, or None for a legacy ownerless mailbox.
    pub async fn current_pc_scope(&self, address: &str) -> AppResult<Option<(String, i64)>> {
        let address = address.trim().to_ascii_lowercase();
        self.call(move |conn| {
            conn.query_row(
                "SELECT owner_host_id, mailbox_generation FROM aimail_client_addresses
                 WHERE lower(address) = ?1 AND owner_host_id IS NOT NULL",
                params![address],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// Fail-closed probe for legacy PC authentication when the Profile runtime is absent.
    /// This is deliberately a direct storage query: routing it through ProfileRuntime would
    /// recreate the fail-open hole this guard exists to close.
    pub async fn address_has_owner_bound_profile_state(&self, address: &str) -> AppResult<bool> {
        let address = address.trim().to_ascii_lowercase();
        self.call(move |conn| {
            let found: i64 = conn.query_row(
                "SELECT CASE WHEN EXISTS (
                    SELECT 1 FROM aimail_client_addresses WHERE lower(address)=?1 AND owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM address_workspace_binding WHERE lower(email_address)=?1 AND owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM address_host_bindings WHERE lower(email_address)=?1 AND owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM external_address_bindings WHERE lower(email_address)=?1 AND owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM did_bindings WHERE lower(address)=?1 AND owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM activation_codes WHERE lower(email_address)=?1 AND owner_host_id IS NOT NULL
                 ) THEN 1 ELSE 0 END",
                params![address],
                |r| r.get(0),
            )?;
            Ok(found != 0)
        })
        .await
    }

    pub async fn aimail_client_has_owner_bound_profile_state(
        &self,
        client_id: &str,
    ) -> AppResult<bool> {
        let client_id = client_id.to_string();
        self.call(move |conn| {
            let found: i64 = conn.query_row(
                "SELECT CASE WHEN EXISTS (
                    SELECT 1 FROM aimail_client_addresses
                    WHERE aimail_client_id=?1 AND owner_host_id IS NOT NULL
                 ) THEN 1 ELSE 0 END",
                params![client_id],
                |r| r.get(0),
            )?;
            Ok(found != 0)
        })
        .await
    }

    pub async fn api_key_has_owner_bound_profile_state(&self, id: i64) -> AppResult<bool> {
        self.call(move |conn| {
            let found: i64 = conn.query_row(
                "SELECT CASE WHEN EXISTS (
                    SELECT 1 FROM api_keys WHERE id=?1 AND owner_host_id IS NOT NULL
                 ) THEN 1 ELSE 0 END",
                params![id],
                |r| r.get(0),
            )?;
            Ok(found != 0)
        })
        .await
    }

    /// True when any durable Profile-owned row or retirement fence exists. Startup must not
    /// continue without a Profile runtime in that state.
    pub async fn database_has_owner_bound_profile_state(&self) -> AppResult<bool> {
        self.call(|conn| {
            let found: i64 = conn.query_row(
                "SELECT CASE WHEN EXISTS (
                    SELECT 1 FROM host_retirements
                    UNION SELECT 1 FROM address_workspace_binding WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM aimail_client_addresses WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM address_host_bindings WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM external_address_bindings WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM external_binding_applications WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM client_host_bindings WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM host_sessions WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM pending_deliveries WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM emails WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM did_bindings WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM email_binding_references WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM api_keys WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM activation_codes WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM whitelists WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM attachment_permissions WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM attachments_meta WHERE owner_host_id IS NOT NULL
                    UNION SELECT 1 FROM agent_state WHERE owner_host_id IS NOT NULL
                 ) THEN 1 ELSE 0 END",
                [],
                |r| r.get(0),
            )?;
            Ok(found != 0)
        })
        .await
    }

    /// Attribute an already-created system mail to the owning Host. The sender is the Gateway
    /// admin, so the generic trigger cannot infer ownership from the mailbox sender.
    pub async fn set_email_owner_host(
        &self,
        id: &str,
        owner_host_id: &str,
        mailbox_generation: i64,
    ) -> AppResult<()> {
        let id = id.to_string();
        let owner = owner_host_id.to_string();
        self.call_tx(move |tx| {
            require_owner_live_tx(tx, Some(&owner))?;
            tx.execute(
                "UPDATE emails SET owner_host_id = ?2, mailbox_generation = ?3
                 WHERE id = ?1 AND owner_host_id IS NULL",
                params![id, owner, mailbox_generation],
            )?;
            Ok(())
        })
        .await
    }

    // ── Phase 1 external address binding ─────────────────────────────

    /// Insert one short-lived public external-binding application.
    pub async fn insert_external_binding_application(
        &self,
        record: ExternalBindingApplicationRecord,
    ) -> AppResult<()> {
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO external_binding_applications
                    (application_id, email_address, name, operation, state, challenge,
                     created_at, expires_at, host_confirmed_at, host_id,
                     host_key_binding_hash, header_secret_hash, header_secret_expires_at,
                     address_host_binding_claims_json, mail_sent_at, completed_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                         ?15, ?16, ?17)",
                params![
                    record.application_id,
                    record.email_address,
                    record.name,
                    record.operation,
                    record.state,
                    record.challenge,
                    record.created_at,
                    record.expires_at,
                    record.host_confirmed_at,
                    record.host_id,
                    record.host_key_binding_hash,
                    record.header_secret_hash,
                    record.header_secret_expires_at,
                    record.address_host_binding_claims_json,
                    record.mail_sent_at,
                    record.completed_at,
                    record.updated_at,
                ],
            )?;
            Ok(())
        })
        .await
    }

    /// Load one external-binding application by id.
    pub async fn get_external_binding_application(
        &self,
        application_id: &str,
    ) -> AppResult<Option<ExternalBindingApplicationRecord>> {
        let application_id = application_id.to_string();
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {EXTERNAL_BINDING_APPLICATION_COLUMNS}
                     FROM external_binding_applications WHERE application_id = ?1"
                ),
                params![application_id],
                external_binding_application_row,
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// One-time transition after the App confirms the Host scope with a Host proof.
    ///
    /// Returns false when the challenge is wrong, already consumed, the application is
    /// not pending, or the 10-minute application window elapsed.
    pub async fn confirm_external_binding_application(
        &self,
        confirm: ExternalBindingApplicationConfirm,
    ) -> AppResult<bool> {
        self.call_tx(move |tx| {
            require_owner_live_tx(tx, Some(&confirm.host_id))?;
            let changed = tx.execute(
                "UPDATE external_binding_applications
                 SET state = 'awaiting_mail', challenge = NULL, host_confirmed_at = ?8,
                     host_id = ?3, owner_host_id = ?3, host_key_binding_hash = ?4,
                     header_secret_hash = ?5, header_secret_expires_at = ?6,
                     address_host_binding_claims_json = ?7, updated_at = ?8
                 WHERE application_id = ?1
                   AND state = 'pending_host_confirmation'
                   AND challenge = ?2
                   AND expires_at > ?8",
                params![
                    confirm.application_id,
                    confirm.challenge,
                    confirm.host_id,
                    confirm.host_key_binding_hash,
                    confirm.header_secret_hash,
                    confirm.header_secret_expires_at,
                    confirm.address_host_binding_claims_json,
                    confirm.now,
                ],
            )?;
            Ok(changed == 1)
        })
        .await
    }

    /// Mark a confirmed application's binding mail as queued.
    pub async fn mark_external_binding_application_mail_sent(
        &self,
        application_id: &str,
        now: i64,
    ) -> AppResult<bool> {
        let application_id = application_id.to_string();
        self.call(move |conn| {
            let changed = conn.execute(
                "UPDATE external_binding_applications
                 SET state = 'mail_sent', mail_sent_at = ?2, updated_at = ?2
                 WHERE application_id = ?1 AND state = 'awaiting_mail'",
                params![application_id, now],
            )?;
            Ok(changed == 1)
        })
        .await
    }

    /// Mark a confirmed application failed when its binding mail could not be queued.
    /// No automatic resend is attempted.
    pub async fn mark_external_binding_application_failed(
        &self,
        application_id: &str,
        now: i64,
    ) -> AppResult<bool> {
        let application_id = application_id.to_string();
        self.call(move |conn| {
            let changed = conn.execute(
                "UPDATE external_binding_applications
                 SET state = 'failed', updated_at = ?2
                 WHERE application_id = ?1 AND state = 'awaiting_mail'",
                params![application_id, now],
            )?;
            Ok(changed == 1)
        })
        .await
    }

    /// Atomically consume a binding mail secret and commit the external AddressHostBinding
    /// and EmailBinding anchor facts.
    ///
    /// This is the one authoritative write for the final App confirmation. It does
    /// not create an AIMail workspace or activation code.
    pub async fn commit_external_address_binding(
        &self,
        commit: ExternalAddressBindingCommit,
    ) -> AppResult<ExternalAddressBindingRecord> {
        let now_text = now_rfc3339();
        let vc_hash: Option<String> = commit
            .email_binding_vc_json
            .as_deref()
            .and_then(|raw| {
                serde_json::from_str::<chain_sdk::did_sdk::VerifiableCredential>(raw).ok()
            })
            .and_then(|vc| did_sdk::vc_hash(&vc).ok())
            .map(|hash| format!("blake2b:{hash}"));
        self.call_tx(move |tx| {
            let fenced: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM host_retirements WHERE host_id = ?1",
                    params![commit.host_id],
                    |r| r.get(0),
                )
                .optional()?;
            if fenced.is_some() {
                return Err(AppError::Conflict("host_retired".into()));
            }
            let app = tx
                .query_row(
                    &format!(
                        "SELECT {EXTERNAL_BINDING_APPLICATION_COLUMNS}
                         FROM external_binding_applications WHERE application_id = ?1"
                    ),
                    params![commit.application_id],
                    external_binding_application_row,
                )
                .optional()?
                .ok_or_else(|| {
                    AppError::NotFound("external_binding_application_not_found".into())
                })?;
            if app.state != "mail_sent" {
                return Err(AppError::Conflict(
                    "external_binding_application_not_mail_sent".into(),
                ));
            }
            if app.email_address != commit.email_address {
                return Err(AppError::Conflict(
                    "external_binding_application_mismatch".into(),
                ));
            }
            if app.header_secret_hash.as_deref() != Some(commit.header_secret_hash.as_str()) {
                return Err(AppError::Conflict("external_binding_secret_invalid".into()));
            }
            if app
                .header_secret_expires_at
                .is_none_or(|until| until <= commit.now)
            {
                return Err(AppError::Conflict("external_binding_secret_expired".into()));
            }
            let operation = app.operation.as_str();
            if operation != "bind" && operation != "renew" {
                return Err(AppError::Conflict(
                    "external_binding_application_mismatch".into(),
                ));
            }

            let existing = tx
                .query_row(
                    &format!(
                        "SELECT {EXTERNAL_ADDRESS_BINDING_COLUMNS}
                         FROM external_address_bindings WHERE email_address = ?1
                         ORDER BY version DESC LIMIT 1"
                    ),
                    params![commit.email_address],
                    external_address_binding_row,
                )
                .optional()?;
            let existing_active = existing
                .as_ref()
                .filter(|row| row.state == "active" && row.valid_until > commit.now);
            if operation == "bind" {
                if existing_active.is_some() {
                    return Err(AppError::Conflict("address_already_bound".into()));
                }
            } else {
                let Some(bound) = existing_active else {
                    return Err(AppError::Conflict("renew_requires_active_binding".into()));
                };
                if bound.host_id != commit.host_id
                    || bound.mail_signing_did != commit.mail_signing_did
                    || bound.key_agreement_public_key != commit.key_agreement_public_key
                {
                    return Err(AppError::Conflict("renew_binding_mismatch".into()));
                }
            }

            let active_host_binding = tx
                .query_row(
                    "SELECT binding_hash, email_address, host_id, issuer_did, claims_json,
                            valid_until, state, created_at, updated_at, revoked_at
                     FROM address_host_bindings
                     WHERE email_address = ?1 AND state = 'active'
                       AND (valid_until IS NULL OR valid_until > ?2)
                     ORDER BY created_at DESC, binding_hash DESC LIMIT 1",
                    params![commit.email_address, commit.now],
                    address_host_binding_row,
                )
                .optional()?;
            if operation == "bind" {
                if active_host_binding.is_some() {
                    return Err(AppError::Conflict("address_has_active_host_binding".into()));
                }
            } else {
                let Some(bound) = existing_active else {
                    return Err(AppError::Conflict("renew_requires_active_binding".into()));
                };
                if active_host_binding
                    .as_ref()
                    .map(|row| row.binding_hash.as_str())
                    != Some(bound.address_host_binding_hash.as_str())
                {
                    // Gateway service_issuer rotation: the old AddressHostBinding is retained
                    // historical/revoked, the external address binding stays active, and the
                    // same Host may reissue a new claims hash under the current issuer.
                    let old_binding = tx
                        .query_row(
                            "SELECT binding_hash, email_address, host_id, issuer_did, claims_json,
                                    valid_until, state, created_at, updated_at, revoked_at
                             FROM address_host_bindings WHERE binding_hash = ?1",
                            params![bound.address_host_binding_hash],
                            address_host_binding_row,
                        )
                        .optional()?;
                    let rotation_rebind = old_binding.as_ref().is_some_and(|row| {
                        row.host_id == commit.host_id
                            && row.email_address == commit.email_address
                            && row.issuer_did != commit.address_host_binding_issuer_did
                    });
                    if !rotation_rebind {
                        return Err(AppError::Conflict("renew_binding_stale".into()));
                    }
                }
            }

            // Expiry releases address control: old active rows for this address are
            // revoked (history stays in the anchor records) before the new one lands.
            tx.execute(
                "UPDATE address_host_bindings
                 SET state = 'revoked', revoked_at = ?2, updated_at = ?2
                 WHERE email_address = ?1 AND state = 'active'",
                params![commit.email_address, now_text],
            )?;

            // History is append-only: retire the currently active generation, then insert the
            // next version with its own immutable claims/anchor/VC bytes. Never mutate an old row.
            tx.execute(
                "UPDATE external_address_bindings
                 SET state = 'revoked', revoked_at = ?2,
                     revoked_reason = COALESCE(revoked_reason, 'superseded'),
                     updated_at = ?2
                 WHERE email_address = ?1 AND state = 'active'",
                params![commit.email_address, commit.now],
            )?;
            let next_version = existing
                .as_ref()
                .map(|row| row.version + 1)
                .unwrap_or(1);
            let binding_id = format!("extbinding:{}:{}", commit.email_address, next_version);
            tx.execute(
                "INSERT INTO external_address_bindings
                    (binding_id, email_address, version, name, host_id, host_key_binding_hash,
                     mail_signing_did, key_agreement_public_key, address_host_binding_hash,
                     email_binding_anchor_id, email_binding_vc_json, valid_from,
                     valid_until, state, created_at, updated_at, unbound_at, owner_host_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
                         ?13, 'active', ?14, ?14, NULL, ?5)",
                params![
                    binding_id,
                    commit.email_address,
                    next_version,
                    commit.name,
                    commit.host_id,
                    commit.host_key_binding_hash,
                    commit.mail_signing_did,
                    commit.key_agreement_public_key,
                    commit.address_host_binding_hash,
                    commit.email_binding_anchor_id,
                    commit.email_binding_vc_json,
                    commit.valid_from,
                    commit.valid_until,
                    commit.now,
                ],
            )?;

            tx.execute(
                "INSERT INTO address_host_bindings
                    (binding_hash, email_address, host_id, issuer_did, claims_json,
                     valid_until, state, created_at, updated_at, revoked_at, owner_host_id,
                     binding_kind)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?7, NULL, ?3, 'external_address')",
                params![
                    commit.address_host_binding_hash,
                    commit.email_address,
                    commit.host_id,
                    commit.address_host_binding_issuer_did,
                    commit.address_host_binding_claims_json,
                    commit.address_host_binding_valid_until,
                    now_text,
                ],
            )?;

            tx.execute(
                "INSERT INTO email_binding_references
                    (anchor_id, address, owner_host_id, binding_kind, vc_hash, valid_until,
                     state, revoked_at, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'external_address', ?4, ?5, 'active', NULL, ?6, ?6)
                 ON CONFLICT(anchor_id) DO UPDATE SET
                    owner_host_id = excluded.owner_host_id,
                    vc_hash = excluded.vc_hash,
                    valid_until = excluded.valid_until,
                    updated_at = excluded.updated_at",
                params![
                    commit.email_binding_anchor_id,
                    commit.email_address,
                    commit.host_id,
                    vc_hash,
                    commit.valid_until,
                    commit.now,
                ],
            )?;

            tx.execute(
                "UPDATE did_bindings SET is_primary = 0
                 WHERE address = ?1 AND purpose = 'mail-signing'",
                params![commit.email_address],
            )?;
            tx.execute(
                "INSERT INTO did_bindings
                    (did, address, purpose, anchor_id, is_primary, active, revoked_at, created_at,
                     owner_host_id, binding_kind)
                 VALUES (?1, ?2, 'mail-signing', ?3, 1, 1, NULL, datetime('now'), ?4, 'external_address')
                 ON CONFLICT(did, address) DO UPDATE SET
                    purpose = 'mail-signing', anchor_id = excluded.anchor_id,
                    is_primary = 1, active = 1, revoked_at = NULL,
                    owner_host_id = excluded.owner_host_id,
                    binding_kind = excluded.binding_kind",
                params![
                    commit.mail_signing_did,
                    commit.email_address,
                    commit.email_binding_anchor_id,
                    commit.host_id
                ],
            )?;

            let completed = tx.execute(
                "UPDATE external_binding_applications
                 SET state = 'completed', completed_at = ?2, updated_at = ?2,
                     header_secret_hash = NULL, challenge = NULL
                 WHERE application_id = ?1 AND state = 'mail_sent'",
                params![commit.application_id, commit.now],
            )?;
            if completed != 1 {
                return Err(AppError::Conflict(
                    "external_binding_application_already_used".into(),
                ));
            }

            tx.query_row(
                &format!(
                    "SELECT {EXTERNAL_ADDRESS_BINDING_COLUMNS}
                     FROM external_address_bindings WHERE email_address = ?1
                     ORDER BY version DESC LIMIT 1"
                ),
                params![commit.email_address],
                external_address_binding_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    /// Load the current external Address binding record for one normalized address.
    pub async fn get_external_address_binding(
        &self,
        email: &str,
    ) -> AppResult<Option<ExternalAddressBindingRecord>> {
        let email = email.trim().to_lowercase();
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {EXTERNAL_ADDRESS_BINDING_COLUMNS}
                     FROM external_address_bindings WHERE email_address = ?1
                     ORDER BY version DESC LIMIT 1"
                ),
                params![email],
                external_address_binding_row,
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// Atomically release one externally bound address from its current Host.
    pub async fn commit_external_address_unbind(
        &self,
        email: &str,
        binding_hash: &str,
        host_id: &str,
        host_key_binding_hash: &str,
        now: i64,
    ) -> AppResult<ExternalAddressBindingRecord> {
        let email = email.trim().to_lowercase();
        let binding_hash = binding_hash.to_string();
        let host_id = host_id.to_string();
        let host_key_binding_hash = host_key_binding_hash.to_string();
        self.call_tx(move |tx| {
            require_owner_live_tx(tx, Some(&host_id))?;
            let row = tx
                .query_row(
                    &format!(
                        "SELECT {EXTERNAL_ADDRESS_BINDING_COLUMNS}
                         FROM external_address_bindings WHERE email_address = ?1
                         ORDER BY version DESC LIMIT 1"
                    ),
                    params![email],
                    external_address_binding_row,
                )
                .optional()?
                .ok_or_else(|| AppError::NotFound("external_binding_not_found".into()))?;
            if row.state != "active" {
                return Err(AppError::Conflict("external_binding_not_active".into()));
            }
            if row.valid_until <= now {
                return Err(AppError::Conflict("external_binding_expired".into()));
            }
            if row.address_host_binding_hash != binding_hash
                || row.host_id != host_id
                || row.host_key_binding_hash != host_key_binding_hash
            {
                return Err(AppError::Conflict("external_binding_stale".into()));
            }
            tx.execute(
                "UPDATE address_host_bindings
                 SET state = 'revoked', revoked_at = ?2, updated_at = ?2
                 WHERE binding_hash = ?1 AND state = 'active'",
                params![binding_hash, now_rfc3339()],
            )?;
            tx.execute(
                "UPDATE external_address_bindings
                 SET state = 'unbound', unbound_at = ?2, updated_at = ?2
                 WHERE binding_id = ?1 AND state = 'active'",
                params![row.binding_id, now],
            )?;
            tx.execute(
                "UPDATE did_bindings
                 SET active = 0, is_primary = 0, revoked_at = datetime('now')
                 WHERE did = ?1 AND address = ?2 AND purpose = 'mail-signing' AND active = 1",
                params![row.mail_signing_did, email],
            )?;
            tx.query_row(
                &format!(
                    "SELECT {EXTERNAL_ADDRESS_BINDING_COLUMNS}
                     FROM external_address_bindings WHERE email_address = ?1
                     ORDER BY version DESC LIMIT 1"
                ),
                params![email],
                external_address_binding_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    /// Look up the authority state for an Address HostBinding claims hash.
    pub async fn get_address_host_binding(
        &self,
        binding_hash: &str,
    ) -> AppResult<Option<AddressHostBindingRecord>> {
        let binding_hash = binding_hash.to_string();
        self.call(move |conn| {
            conn.query_row(
                "SELECT binding_hash, email_address, host_id, issuer_did, claims_json,
                        valid_until, state, created_at, updated_at, revoked_at
                 FROM address_host_bindings WHERE binding_hash = ?1",
                params![binding_hash],
                address_host_binding_row,
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// Find the currently active Address HostBinding for an address.
    pub async fn get_active_address_host_binding(
        &self,
        email: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> AppResult<Option<AddressHostBindingRecord>> {
        let email = email.trim().to_lowercase();
        let now = now.timestamp();
        self.call(move |conn| {
            conn.query_row(
                "SELECT binding_hash, email_address, host_id, issuer_did, claims_json,
                        valid_until, state, created_at, updated_at, revoked_at
                 FROM address_host_bindings
                 WHERE email_address = ?1
                   AND state = 'active'
                   AND (valid_until IS NULL OR valid_until >= ?2)
                 ORDER BY created_at DESC, binding_hash DESC
                 LIMIT 1",
                params![email, now],
                address_host_binding_row,
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// Explicitly revoke one Address HostBinding authority record (idempotent).
    ///
    /// This revokes the claims hash only; the AddressWorkspaceBinding remains unchanged. A later
    /// HostBinding for the same address must use a different claims hash (for example a new
    /// `valid_from` from a fresh offer).
    pub async fn revoke_address_host_binding(
        &self,
        binding_hash: &str,
    ) -> AppResult<AddressHostBindingRecord> {
        let binding_hash = binding_hash.to_string();
        let now = now_rfc3339();
        self.call_tx(move |tx| {
            let existing = tx
                .query_row(
                    "SELECT binding_hash, email_address, host_id, issuer_did, claims_json,
                            valid_until, state, created_at, updated_at, revoked_at
                     FROM address_host_bindings WHERE binding_hash = ?1",
                    params![binding_hash],
                    address_host_binding_row,
                )
                .optional()?;
            let Some(mut record) = existing else {
                return Err(AppError::NotFound(
                    "address_host_binding_not_found".to_string(),
                ));
            };
            if record.state != "revoked" {
                tx.execute(
                    "UPDATE address_host_bindings
                     SET state = 'revoked', revoked_at = ?2, updated_at = ?2
                     WHERE binding_hash = ?1",
                    params![binding_hash, now],
                )?;
                record.state = "revoked".to_string();
                record.revoked_at = Some(now.clone());
                record.updated_at = now;
            }
            Ok(record)
        })
        .await
    }

    /// Look up the membership row for one client/address/system and return its stable host_id.
    pub async fn aimail_client_membership_host(
        &self,
        aimail_client_id: &str,
        address: &str,
        system_id: &str,
    ) -> AppResult<Option<String>> {
        let client = aimail_client_id.trim().to_string();
        let address = address.trim().to_lowercase();
        let system_id = system_id.trim().to_string();
        self.call(move |conn| {
            conn.query_row(
                "SELECT host_id FROM aimail_client_addresses
                 WHERE aimail_client_id = ?1 AND address = ?2 AND system_id = ?3",
                params![client, address, system_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// The current Host membership row for one address (used by registration's
    /// existing-address check and the send/push membership gates).
    pub async fn get_aimail_client_address(
        &self,
        address: &str,
    ) -> AppResult<Option<AimailClientAddressRecord>> {
        let address = address.trim().to_lowercase();
        self.call(move |conn| {
            conn.query_row(
                "SELECT aimail_client_id, system_id, host_id FROM aimail_client_addresses
                 WHERE address = ?1",
                params![address],
                |r| {
                    Ok(AimailClientAddressRecord {
                        client_id: r.get(0)?,
                        system_id: r.get(1)?,
                        host_id: r.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// Atomically commit one activation: the AddressWorkspaceBinding transition plus the
    /// membership HostID/HostDID row. This is the only write path for the mapping state machine.
    ///
    /// Conflict on an active row with a different holder or digest is returned as
    /// `AppError::Conflict("workspace_binding_conflict")` *before* any state is written.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_address_workspace_binding(
        &self,
        aimail_client_id: &str,
        email: &str,
        system_id: &str,
        host_id: &str,
        workspace_binding: &str,
        valid_until: Option<&str>,
        welcome_eligible: bool,
    ) -> AppResult<(
        AddressWorkspaceBindingRecord,
        WorkspaceBindingTransition,
        Option<String>,
    )> {
        self.commit_address_workspace_binding_inner(
            aimail_client_id,
            email,
            system_id,
            host_id,
            workspace_binding,
            valid_until,
            welcome_eligible,
            None,
        )
        .await
    }

    /// Atomically commit an activation's AddressWorkspaceBinding and AddressHostBinding.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_activation_address_binding(
        &self,
        aimail_client_id: &str,
        email: &str,
        system_id: &str,
        host_id: &str,
        workspace_binding: &str,
        valid_until: Option<&str>,
        welcome_eligible: bool,
        pending_host_binding: PendingActivationAddressHostBinding,
    ) -> AppResult<(
        AddressWorkspaceBindingRecord,
        WorkspaceBindingTransition,
        Option<String>,
    )> {
        self.commit_address_workspace_binding_inner(
            aimail_client_id,
            email,
            system_id,
            host_id,
            workspace_binding,
            valid_until,
            welcome_eligible,
            Some(pending_host_binding),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_address_workspace_binding_inner(
        &self,
        aimail_client_id: &str,
        email: &str,
        system_id: &str,
        host_id: &str,
        workspace_binding: &str,
        valid_until: Option<&str>,
        welcome_eligible: bool,
        pending_host_binding: Option<PendingActivationAddressHostBinding>,
    ) -> AppResult<(
        AddressWorkspaceBindingRecord,
        WorkspaceBindingTransition,
        Option<String>,
    )> {
        let client = aimail_client_id.trim().to_string();
        let email = email.trim().to_lowercase();
        let system_id = system_id.trim().to_string();
        let host_id = host_id.trim().to_string();
        let workspace_binding = workspace_binding.trim().to_lowercase();
        let valid_until = valid_until.map(str::to_string);
        let now = now_rfc3339();
        let result = self
            .call_tx(move |tx| {
                let existing = tx
                    .query_row(
                        "SELECT email_address, system_id, holder_host_id, workspace_binding,
                                mapping_version, state, valid_until, welcome_state, welcome_at,
                                created_at, updated_at, unbound_at, welcome_ready, welcome_lease_until
                         FROM address_workspace_binding WHERE email_address = ?1",
                        params![email],
                        address_workspace_binding_row,
                    )
                    .optional()?;
                let transition = match existing.as_ref() {
                    Some(row) if row.state == "active" => {
                        if row.holder_host_id != host_id
                            || row.workspace_binding != workspace_binding
                        {
                            return Err(AppError::Conflict(
                                "workspace_binding_conflict".to_string(),
                            ));
                        }
                        // Address HostBindings mirror the AddressWorkspaceBinding validity.
                        // Any validity change requires a fresh HostBinding; keep the old one
                        // from outliving its authorization window.
                        if row.valid_until.as_deref() != valid_until.as_deref() {
                            revoke_active_address_host_bindings_tx(tx, &email, &now)?;
                        }
                        tx.execute(
                            "UPDATE address_workspace_binding
                             SET system_id = ?2, valid_until = ?3, updated_at = ?4
                             WHERE email_address = ?1 AND state = 'active'",
                            params![email, system_id, valid_until, now],
                        )?;
                        WorkspaceBindingTransition::Renewed
                    }
                    Some(row) if row.state == "unbound" => {
                        let same_mapping = row.holder_host_id == host_id
                            && row.workspace_binding == workspace_binding;
                        let version = if same_mapping {
                            row.mapping_version
                        } else {
                            row.mapping_version + 1
                        };
                        revoke_active_address_host_bindings_tx(tx, &email, &now)?;
                        tx.execute(
                            "UPDATE address_workspace_binding
                             SET system_id = ?2, holder_host_id = ?3, workspace_binding = ?4,
                                 mapping_version = ?5, state = 'active', valid_until = ?6,
                                 updated_at = ?7, unbound_at = NULL
                             WHERE email_address = ?1 AND state = 'unbound'",
                            params![
                                email,
                                system_id,
                                host_id,
                                workspace_binding,
                                version,
                                valid_until,
                                now
                            ],
                        )?;
                        if same_mapping {
                            WorkspaceBindingTransition::Restored
                        } else {
                            WorkspaceBindingTransition::Remapped
                        }
                    }
                    Some(row) => {
                        return Err(AppError::Internal(format!(
                            "address_workspace_binding has invalid state '{}'",
                            row.state
                        )));
                    }
                    None => {
                        let welcome_state = if welcome_eligible { "pending" } else { "none" };
                        revoke_active_address_host_bindings_tx(tx, &email, &now)?;
                        tx.execute(
                            "INSERT INTO address_workspace_binding
                                (email_address, system_id, holder_host_id, workspace_binding,
                                 mapping_version, state, valid_until, welcome_state, welcome_at,
                                 created_at, updated_at, unbound_at)
                             VALUES (?1, ?2, ?3, ?4, 1, 'active', ?5, ?6, NULL, ?7, ?7, NULL)",
                            params![
                                email,
                                system_id,
                                host_id,
                                workspace_binding,
                                valid_until,
                                welcome_state,
                                now
                            ],
                        )?;
                        WorkspaceBindingTransition::Created
                    }
                };
                let previous: Option<String> = tx
                    .query_row(
                        "SELECT aimail_client_id FROM aimail_client_addresses WHERE address = ?1",
                        params![email],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?;
                tx.execute(
                    "INSERT INTO aimail_client_addresses
                        (address, aimail_client_id, system_id, host_id)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(address) DO UPDATE SET
                       aimail_client_id = excluded.aimail_client_id,
                       system_id = excluded.system_id,
                       host_id = excluded.host_id",
                    params![email, client, system_id, host_id],
                )?;
                if let Some(previous_owner) = previous.as_deref() {
                    if previous_owner != client {
                        tx.execute(
                            "INSERT INTO aimail_client_transfers
                             (address, old_client_id, new_client_id, system_id, owner_host_id)
                             VALUES (?1, ?2, ?3, ?4,
                                (SELECT owner_host_id FROM address_workspace_binding
                                 WHERE lower(email_address)=lower(?1) LIMIT 1))",
                            params![email, previous_owner, client, system_id],
                        )?;
                    }
                }
                if let Some(pending) = pending_host_binding {
                    let workspace_state: (String, String, Option<String>) = tx.query_row(
                        "SELECT state, holder_host_id, valid_until
                         FROM address_workspace_binding WHERE email_address = ?1",
                        params![email],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )?;
                    if workspace_state.0 != "active"
                        || workspace_state.1 != pending.host_id
                        || workspace_binding_valid_until_epoch(workspace_state.2.as_deref())?
                            != pending.valid_until
                    {
                        return Err(AppError::Conflict(
                            "address_host_binding_stale".to_string(),
                        ));
                    }
                    tx.execute(
                        "UPDATE address_host_bindings
                         SET state = 'revoked', revoked_at = ?2, updated_at = ?2
                         WHERE email_address = ?1 AND state = 'active' AND binding_hash <> ?3",
                        params![email, now, pending.binding_hash],
                    )?;
                    tx.execute(
                        "INSERT INTO address_host_bindings
                            (binding_hash, email_address, host_id, issuer_did, claims_json,
                             valid_until, state, created_at, updated_at, revoked_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?7, NULL)
                         ON CONFLICT(binding_hash) DO UPDATE SET
                            email_address = excluded.email_address,
                            host_id = excluded.host_id,
                            issuer_did = excluded.issuer_did,
                            claims_json = excluded.claims_json,
                            valid_until = excluded.valid_until,
                            state = 'active',
                            updated_at = excluded.updated_at,
                            revoked_at = NULL",
                        params![
                            pending.binding_hash,
                            email,
                            pending.host_id,
                            pending.issuer_did,
                            pending.claims_json,
                            pending.valid_until,
                            now
                        ],
                    )?;
                }
                let record = tx.query_row(
                    "SELECT email_address, system_id, holder_host_id, workspace_binding,
                            mapping_version, state, valid_until, welcome_state, welcome_at,
                            created_at, updated_at, unbound_at, welcome_ready, welcome_lease_until
                     FROM address_workspace_binding WHERE email_address = ?1",
                    params![email],
                    address_workspace_binding_row,
                )?;
                Ok((record, transition, previous))
            })
            .await?;
        if let Some(prev) = result.2.as_deref() {
            if prev != aimail_client_id {
                self.invalidate_workspace_binding_witnesses(prev);
            }
        }
        self.invalidate_workspace_binding_witnesses(aimail_client_id);
        Ok(result)
    }

    /// Owner release: active + matching holder/digest → unbound (pending welcome becomes
    /// cancelled). An already-unbound or missing row is an idempotent success.
    pub async fn release_address_workspace_binding(
        &self,
        aimail_client_id: &str,
        email: &str,
        host_id: &str,
        workspace_binding: &str,
    ) -> AppResult<WorkspaceBindingRelease> {
        let email = email.trim().to_lowercase();
        let host_id = host_id.trim().to_string();
        let workspace_binding = workspace_binding.trim().to_lowercase();
        let now = now_rfc3339();
        let outcome = self
            .call_tx(move |tx| {
                let existing = tx
                    .query_row(
                        "SELECT email_address, system_id, holder_host_id, workspace_binding,
                                mapping_version, state, valid_until, welcome_state, welcome_at,
                                created_at, updated_at, unbound_at, welcome_ready, welcome_lease_until
                         FROM address_workspace_binding WHERE email_address = ?1",
                        params![email],
                        address_workspace_binding_row,
                    )
                    .optional()?;
                let Some(row) = existing else {
                    revoke_active_address_host_bindings_tx(tx, &email, &now)?;
                    return Ok(WorkspaceBindingRelease::AlreadyUnbound {
                        mapping_version: None,
                    });
                };
                if row.state == "unbound" {
                    revoke_active_address_host_bindings_tx(tx, &email, &now)?;
                    return Ok(WorkspaceBindingRelease::AlreadyUnbound {
                        mapping_version: Some(row.mapping_version),
                    });
                }
                if row.state != "active" {
                    return Err(AppError::Internal(format!(
                        "address_workspace_binding has invalid state '{}'",
                        row.state
                    )));
                }
                if row.holder_host_id != host_id || row.workspace_binding != workspace_binding {
                    return Err(AppError::Conflict("workspace_binding_conflict".to_string()));
                }
                revoke_active_address_host_bindings_tx(tx, &email, &now)?;
                tx.execute(
                    "UPDATE address_workspace_binding
                     SET state = 'unbound',
                         unbound_at = ?2,
                         updated_at = ?2,
                         welcome_lease_until = NULL,
                         welcome_state = CASE
                             WHEN welcome_state IN ('pending', 'sending') THEN 'cancelled'
                             ELSE welcome_state
                         END
                     WHERE email_address = ?1 AND state = 'active'",
                    params![email, now],
                )?;
                let welcome_state: String = tx.query_row(
                    "SELECT welcome_state FROM address_workspace_binding WHERE email_address = ?1",
                    params![email],
                    |r| r.get(0),
                )?;
                Ok(WorkspaceBindingRelease::Released {
                    mapping_version: row.mapping_version,
                    welcome_state,
                })
            })
            .await?;
        self.invalidate_workspace_binding_witnesses(aimail_client_id);
        Ok(outcome)
    }

    /// Bindings whose first-activation welcome is ready for the worker (oldest first).
    /// The first-pull readiness flag must be set by a successful claim-bearing pull.
    pub async fn list_pending_welcome_bindings(
        &self,
        limit: i64,
    ) -> AppResult<Vec<AddressWorkspaceBindingRecord>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT email_address, system_id, holder_host_id, workspace_binding,
                        mapping_version, state, valid_until, welcome_state, welcome_at,
                        created_at, updated_at, unbound_at, welcome_ready, welcome_lease_until
                 FROM address_workspace_binding
                 WHERE state = 'active' AND welcome_state = 'pending' AND welcome_ready = 1
                 ORDER BY updated_at, email_address LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit], address_workspace_binding_row)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
        })
        .await
    }

    /// Atomically claim one ready pending welcome (`pending → sending`), fixing `welcome_at`
    /// once and writing a reclaim lease for the `sending` state.
    pub async fn claim_pending_welcome(
        &self,
        email: &str,
    ) -> AppResult<Option<AddressWorkspaceBindingRecord>> {
        let email = email.trim().to_lowercase();
        let now = now_rfc3339();
        let lease_until = (chrono::Utc::now() + chrono::Duration::seconds(WELCOME_SEND_LEASE_SECS))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call_tx(move |tx| {
            let changed = tx.execute(
                "UPDATE address_workspace_binding
                 SET welcome_state = 'sending',
                     welcome_at = COALESCE(welcome_at, ?2),
                     welcome_lease_until = ?3,
                     updated_at = ?2
                 WHERE email_address = ?1
                   AND state = 'active'
                   AND welcome_state = 'pending'
                   AND welcome_ready = 1",
                params![email, now, lease_until],
            )?;
            if changed == 0 {
                return Ok(None);
            }
            tx.query_row(
                "SELECT email_address, system_id, holder_host_id, workspace_binding,
                        mapping_version, state, valid_until, welcome_state, welcome_at,
                        created_at, updated_at, unbound_at, welcome_ready, welcome_lease_until
                 FROM address_workspace_binding WHERE email_address = ?1",
                params![email],
                address_workspace_binding_row,
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// Mark active pending welcomes ready after a successful pull/stream/ack that
    /// carried the matching workspace-binding claim. This is the approved
    /// first-pull fallback: automatic delivery waits for `welcome_ready = 1`.
    pub async fn mark_welcome_ready(&self, addresses: &[String]) -> AppResult<usize> {
        if addresses.is_empty() {
            return Ok(0);
        }
        let addresses: Vec<String> = addresses
            .iter()
            .map(|address| address.trim().to_lowercase())
            .filter(|address| !address.is_empty())
            .collect();
        if addresses.is_empty() {
            return Ok(0);
        }
        self.call(move |conn| {
            let placeholders: Vec<String> =
                (1..=addresses.len()).map(|i| format!("?{i}")).collect();
            let sql = format!(
                "UPDATE address_workspace_binding
                 SET welcome_ready = 1
                 WHERE state = 'active' AND welcome_state = 'pending' AND welcome_ready = 0
                   AND email_address IN ({})",
                placeholders.join(",")
            );
            let params: Vec<&dyn rusqlite::types::ToSql> = addresses
                .iter()
                .map(|a| a as &dyn rusqlite::types::ToSql)
                .collect();
            let changed = conn.execute(&sql, params.as_slice())?;
            Ok(changed)
        })
        .await
    }

    /// Reclaim `sending` welcomes whose lease expired (crash/restart fallback). The
    /// row returns to `pending`; `welcome_at` is preserved for deterministic retries.
    pub async fn reclaim_stale_welcome_leases(&self) -> AppResult<usize> {
        let now = now_rfc3339();
        self.call(move |conn| {
            let changed = conn.execute(
                "UPDATE address_workspace_binding
                 SET welcome_state = 'pending', welcome_lease_until = NULL, updated_at = ?1
                 WHERE state = 'active'
                   AND welcome_state = 'sending'
                   AND (welcome_lease_until IS NULL OR welcome_lease_until <= ?1)",
                params![now],
            )?;
            Ok(changed)
        })
        .await
    }

    /// Finish a claimed welcome: success → sent (unless the address became unbound, then
    /// cancelled); failure → back to pending so the periodic scan retries.
    pub async fn finish_welcome_delivery(&self, email: &str, delivered: bool) -> AppResult<()> {
        let email = email.trim().to_lowercase();
        let now = now_rfc3339();
        self.call(move |conn| {
            if delivered {
                conn.execute(
                    "UPDATE address_workspace_binding
                     SET welcome_state = CASE WHEN state = 'active' THEN 'sent' ELSE 'cancelled' END,
                         welcome_lease_until = NULL,
                         updated_at = ?2
                     WHERE email_address = ?1 AND welcome_state = 'sending'",
                    params![email, now],
                )?;
            } else {
                conn.execute(
                    "UPDATE address_workspace_binding
                     SET welcome_state = CASE WHEN state = 'active' THEN 'pending' ELSE 'cancelled' END,
                         welcome_lease_until = NULL,
                         updated_at = ?2
                     WHERE email_address = ?1 AND welcome_state = 'sending'",
                    params![email, now],
                )?;
            }
            Ok(())
        })
        .await
    }

    /// Abandon a claimed welcome without sending (manager/persona conditions changed).
    pub async fn abandon_welcome(&self, email: &str) -> AppResult<()> {
        let email = email.trim().to_lowercase();
        let now = now_rfc3339();
        self.call(move |conn| {
            conn.execute(
                "UPDATE address_workspace_binding
                 SET welcome_state = 'none', welcome_lease_until = NULL, updated_at = ?2
                 WHERE email_address = ?1 AND welcome_state = 'sending' AND state = 'active'",
                params![email, now],
            )?;
            Ok(())
        })
        .await
    }

    /// Create one pending manager transfer. Refuses when another pending transfer exists
    /// (expired pending rows are resolved first) and when the current manager no longer
    /// matches the request's old_manager.
    pub async fn create_manager_transfer(
        &self,
        system_id: &str,
        address: &str,
        old_manager: &str,
        new_manager: &str,
        token_hash: &str,
        expires_at: &str,
    ) -> AppResult<ManagerTransferRecord> {
        let system_id = system_id.trim().to_string();
        let address = address.trim().to_lowercase();
        let old_manager = old_manager.trim().to_lowercase();
        let new_manager = new_manager.trim().to_lowercase();
        let token_hash = token_hash.trim().to_string();
        let expires_at = expires_at.trim().to_string();
        let now = now_rfc3339();
        let id = format!("mgr_{}", uuid::Uuid::new_v4());
        let id_for_tx = id.clone();
        self.call_tx(move |tx| {
            let pending = tx
                .query_row(
                    "SELECT id, state, expires_at FROM manager_transfers
                     WHERE address = ?1 AND state = 'pending' LIMIT 1",
                    params![address],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
                )
                .optional()?;
            if let Some((pending_id, _, pending_expires)) = pending {
                if pending_expires <= now {
                    tx.execute(
                        "UPDATE manager_transfers SET state = 'expired', resolved_at = ?2 WHERE id = ?1",
                        params![pending_id, now],
                    )?;
                } else {
                    return Err(AppError::Conflict(
                        "a manager change is already pending for this address".to_string(),
                    ));
                }
            }
            let meta: Option<(String, String)> = tx
                .query_row(
                    "SELECT system_id, manager_address FROM domain_addr_meta WHERE email_address = ?1",
                    params![address],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((meta_system_id, meta_manager)) = meta else {
                return Err(AppError::NotFound(format!(
                    "agent metadata not found for {address}"
                )));
            };
            if meta_system_id != system_id || !meta_manager.eq_ignore_ascii_case(&old_manager) {
                return Err(AppError::Conflict(
                    "address manager changed before the request was recorded".to_string(),
                ));
            }
            tx.execute(
                "INSERT INTO manager_transfers
                    (id, system_id, address, old_manager, new_manager, token_hash, state,
                     expires_at, created_at, resolved_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7, ?8, NULL)",
                params![
                    id_for_tx,
                    system_id,
                    address,
                    old_manager,
                    new_manager,
                    token_hash,
                    expires_at,
                    now
                ],
            )?;
            tx.query_row(
                "SELECT id, system_id, address, old_manager, new_manager, token_hash, state,
                        expires_at, created_at, resolved_at
                 FROM manager_transfers WHERE id = ?1",
                params![id_for_tx],
                manager_transfer_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    /// The pending transfer for one managed address, if any.
    pub async fn get_pending_manager_transfer(
        &self,
        address: &str,
    ) -> AppResult<Option<ManagerTransferRecord>> {
        let address = address.trim().to_lowercase();
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, system_id, address, old_manager, new_manager, token_hash, state,
                        expires_at, created_at, resolved_at
                 FROM manager_transfers WHERE address = ?1 AND state = 'pending' LIMIT 1",
                params![address],
                manager_transfer_row,
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    /// New-manager confirmation: the pending transfer is verified (sender = new manager,
    /// token, expiry, unchanged old manager) and `domain_addr_meta.manager_address` plus the
    /// manager whitelist are updated in the SAME transaction.
    pub async fn confirm_manager_transfer(
        &self,
        address: &str,
        sender: &str,
        token_hash: &str,
    ) -> AppResult<ManagerTransferOutcome> {
        let address = address.trim().to_lowercase();
        let sender = sender.trim().to_lowercase();
        let token_hash = token_hash.trim().to_string();
        let now = now_rfc3339();
        let outcome = self
            .call_tx(move |tx| {
                let pending = tx
                    .query_row(
                        "SELECT id, system_id, address, old_manager, new_manager, token_hash,
                                state, expires_at, created_at, resolved_at
                         FROM manager_transfers WHERE address = ?1 AND state = 'pending' LIMIT 1",
                        params![address],
                        manager_transfer_row,
                    )
                    .optional()?;
                let Some(pending) = pending else {
                    return Ok(ManagerTransferOutcome::Failed {
                        reason: "no pending manager change for this address".to_string(),
                    });
                };
                if pending.expires_at <= now {
                    tx.execute(
                        "UPDATE manager_transfers SET state = 'expired', resolved_at = ?2 WHERE id = ?1",
                        params![pending.id, now],
                    )?;
                    return Ok(ManagerTransferOutcome::Failed {
                        reason: "manager change confirmation has expired".to_string(),
                    });
                }
                if !pending.new_manager.eq_ignore_ascii_case(&sender) {
                    return Ok(ManagerTransferOutcome::Failed {
                        reason: format!(
                            "sender {sender} is not the pending new manager of {address}"
                        ),
                    });
                }
                if pending.token_hash != token_hash {
                    return Ok(ManagerTransferOutcome::Failed {
                        reason: "manager change token does not match".to_string(),
                    });
                }
                let meta: Option<(String, String)> = tx
                    .query_row(
                        "SELECT system_id, manager_address FROM domain_addr_meta WHERE email_address = ?1",
                        params![address],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let Some((meta_system_id, meta_manager)) = meta else {
                    tx.execute(
                        "UPDATE manager_transfers SET state = 'cancelled', resolved_at = ?2 WHERE id = ?1",
                        params![pending.id, now],
                    )?;
                    return Ok(ManagerTransferOutcome::Failed {
                        reason: "agent metadata is missing".to_string(),
                    });
                };
                if meta_system_id != pending.system_id
                    || !meta_manager.eq_ignore_ascii_case(&pending.old_manager)
                {
                    tx.execute(
                        "UPDATE manager_transfers SET state = 'cancelled', resolved_at = ?2 WHERE id = ?1",
                        params![pending.id, now],
                    )?;
                    return Ok(ManagerTransferOutcome::Failed {
                        reason:
                            "the address manager changed after this request was created".to_string(),
                    });
                }
                tx.execute(
                    "UPDATE domain_addr_meta
                     SET manager_address = ?2, updated_at = ?3
                     WHERE email_address = ?1",
                    params![address, pending.new_manager, now],
                )?;
                if !pending.old_manager.is_empty() {
                    tx.execute(
                        "DELETE FROM whitelists
                         WHERE system_id = ?1 AND domain_addr = ?2 AND value = ?3",
                        params![pending.system_id, address, pending.old_manager],
                    )?;
                }
                tx.execute(
                    "INSERT INTO whitelists
                        (system_id, domain_addr, direction, value, description, is_active,
                         created_at, category, api_key_id)
                     VALUES (?1, ?2, 'all', ?3, ?4, 1, ?5, 'system', NULL)
                     ON CONFLICT(system_id, domain_addr, value) DO UPDATE SET
                       direction = 'all',
                       is_active = 1,
                       description = excluded.description",
                    params![
                        pending.system_id,
                        address,
                        pending.new_manager,
                        "Agent ↔ Manager (auto-synced)",
                        now
                    ],
                )?;
                tx.execute(
                    "UPDATE manager_transfers SET state = 'confirmed', resolved_at = ?2 WHERE id = ?1",
                    params![pending.id, now],
                )?;
                Ok(ManagerTransferOutcome::Confirmed {
                    old_manager: pending.old_manager,
                    new_manager: pending.new_manager,
                    system_id: pending.system_id,
                })
            })
            .await?;
        if let ManagerTransferOutcome::Confirmed {
            old_manager,
            new_manager,
            ..
        } = &outcome
        {
            self.whitelist_cache.invalidate(old_manager);
            self.whitelist_cache.invalidate(new_manager);
        }
        Ok(outcome)
    }

    /// Old-manager cancellation of a pending transfer. The current authenticated manager
    /// may cancel without the confirmation token; when a token is supplied it must match.
    pub async fn cancel_manager_transfer(
        &self,
        address: &str,
        sender: &str,
        token_hash: Option<&str>,
    ) -> AppResult<ManagerTransferOutcome> {
        let address = address.trim().to_lowercase();
        let sender = sender.trim().to_lowercase();
        let token_hash = token_hash.map(|value| value.trim().to_string());
        let now = now_rfc3339();
        self.call_tx(move |tx| {
            let pending = tx
                .query_row(
                    "SELECT id, system_id, address, old_manager, new_manager, token_hash,
                            state, expires_at, created_at, resolved_at
                     FROM manager_transfers WHERE address = ?1 AND state = 'pending' LIMIT 1",
                    params![address],
                    manager_transfer_row,
                )
                .optional()?;
            let Some(pending) = pending else {
                return Ok(ManagerTransferOutcome::Failed {
                    reason: "no pending manager change for this address".to_string(),
                });
            };
            if pending.expires_at <= now {
                tx.execute(
                    "UPDATE manager_transfers SET state = 'expired', resolved_at = ?2 WHERE id = ?1",
                    params![pending.id, now],
                )?;
                return Ok(ManagerTransferOutcome::Failed {
                    reason: "manager change request has expired".to_string(),
                });
            }
            let meta_manager: Option<String> = tx
                .query_row(
                    "SELECT manager_address FROM domain_addr_meta WHERE email_address = ?1",
                    params![address],
                    |r| r.get(0),
                )
                .optional()?;
            if !meta_manager
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case(&sender))
                || !pending.old_manager.eq_ignore_ascii_case(&sender)
            {
                return Ok(ManagerTransferOutcome::Failed {
                    reason: format!("sender {sender} is not the current manager of {address}"),
                });
            }
            if let Some(token_hash) = token_hash.as_deref() {
                if pending.token_hash != token_hash {
                    return Ok(ManagerTransferOutcome::Failed {
                        reason: "manager change token does not match".to_string(),
                    });
                }
            }
            tx.execute(
                "UPDATE manager_transfers SET state = 'cancelled', resolved_at = ?2 WHERE id = ?1",
                params![pending.id, now],
            )?;
            Ok(ManagerTransferOutcome::Cancelled {
                old_manager: pending.old_manager,
                new_manager: pending.new_manager,
                system_id: pending.system_id,
            })
        })
        .await
    }

    /// Platform-only manager recovery: update manager + whitelist, cancel a stale pending
    /// transfer, and write a durable audit row — all in one transaction.
    pub async fn recover_address_manager(
        &self,
        address: &str,
        new_manager: &str,
        actor: &str,
        reason: &str,
    ) -> AppResult<Option<ManagerRecoveryOutcome>> {
        let address = address.trim().to_lowercase();
        let new_manager = new_manager.trim().to_lowercase();
        let actor = actor.trim().to_string();
        let reason = reason.trim().to_string();
        let now = now_rfc3339();
        let new_manager_for_cache = new_manager.clone();
        let outcome = self
            .call_tx(move |tx| {
                let meta: Option<(String, String)> = tx
                    .query_row(
                        "SELECT system_id, manager_address FROM domain_addr_meta WHERE email_address = ?1",
                        params![address],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let Some((system_id, old_manager)) = meta else {
                    return Ok(None);
                };
                tx.execute(
                    "UPDATE domain_addr_meta
                     SET manager_address = ?2, updated_at = ?3
                     WHERE email_address = ?1",
                    params![address, new_manager, now],
                )?;
                if !old_manager.is_empty() {
                    tx.execute(
                        "DELETE FROM whitelists
                         WHERE system_id = ?1 AND domain_addr = ?2 AND value = ?3",
                        params![system_id, address, old_manager],
                    )?;
                }
                tx.execute(
                    "INSERT INTO whitelists
                        (system_id, domain_addr, direction, value, description, is_active,
                         created_at, category, api_key_id)
                     VALUES (?1, ?2, 'all', ?3, ?4, 1, ?5, 'system', NULL)
                     ON CONFLICT(system_id, domain_addr, value) DO UPDATE SET
                       direction = 'all',
                       is_active = 1,
                       description = excluded.description",
                    params![
                        system_id,
                        address,
                        new_manager,
                        "Agent ↔ Manager (platform recovery)",
                        now
                    ],
                )?;
                tx.execute(
                    "UPDATE manager_transfers
                     SET state = 'cancelled', resolved_at = ?2
                     WHERE address = ?1 AND state = 'pending'",
                    params![address, now],
                )?;
                tx.execute(
                    "INSERT INTO manager_recoveries
                        (email_address, system_id, old_manager, new_manager, actor, reason, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![address, system_id, old_manager, new_manager, actor, reason, now],
                )?;
                Ok(Some(ManagerRecoveryOutcome {
                    old_manager,
                    new_manager,
                    system_id,
                }))
            })
            .await?;
        if let Some(recovery) = outcome.as_ref() {
            self.whitelist_cache.invalidate(&recovery.old_manager);
            self.whitelist_cache.invalidate(&new_manager_for_cache);
        }
        Ok(outcome)
    }
}

pub fn api_key_row(r: &rusqlite::Row) -> rusqlite::Result<ApiKeyRecord> {
    Ok(ApiKeyRecord {
        id: r.get(0)?,
        system_id: r.get(1)?,
        email_address: r.get(2)?,
        key_hash: r.get(3)?,
        key_prefix: r.get(4)?,
        scopes: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default(),
        is_active: r.get::<_, i32>(6)? != 0,
        created_at: r.get(7)?,
        expires_at: r.get(8)?,
        last_used_at: r.get(9)?,
        category: r.get(10)?,
        activation_code_hash: r.get(11)?,
        activation_expires_at: r.get(12)?,
        claimed_at: r.get(13)?,
    })
}

impl Database {
    /// Sealing of stored credential material (2026-09-22): seal historical plaintext hashes (`sha256(raw_key)`) in place into `v1:...`.
    ///
    /// Idempotent - already-sealed rows are skipped, so the migration can be interrupted/re-run; it also means it can be rolled back anytime (the code accepts both forms).
    /// Returns (newly sealed count, skipped count).
    pub async fn reseal_api_keys(&self) -> AppResult<(usize, usize)> {
        use crate::core::api::seal;
        let key = seal::key_ref().ok_or_else(|| {
            AppError::Internal("seal key not loaded — refusing to reseal credentials".into())
        })?;
        self.call_tx(move |conn| {
            let rows: Vec<(i64, String)> = {
                let mut stmt = conn.prepare("SELECT id, key_hash FROM api_keys")?;
                let it = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
                it.collect::<Result<Vec<_>, _>>()?
            };
            let (mut done, mut skipped) = (0usize, 0usize);
            for (id, stored) in rows {
                if seal::is_sealed(&stored) {
                    skipped += 1;
                    continue;
                }
                let sealed = seal::seal(key, &stored)
                    .map_err(|e| AppError::Internal(format!("seal failed: {e}")))?;
                conn.execute(
                    "UPDATE api_keys SET key_hash = ?1 WHERE id = ?2",
                    rusqlite::params![sealed, id],
                )?;
                done += 1;
            }
            Ok((done, skipped))
        })
        .await
    }

    /// Count sealed credential rows (used by the startup fail-closed check: sealed material present but the ServiceID seal leaf unavailable => refuse to start).
    pub async fn count_sealed_api_keys(&self) -> AppResult<usize> {
        self.call_tx(|conn| {
            let n: i64 = conn.query_row(
                "SELECT COUNT(*) FROM api_keys WHERE key_hash LIKE 'v1:%'",
                [],
                |r| r.get(0),
            )?;
            Ok(n as usize)
        })
        .await
    }

    /// Ensure an activated agent address has a system_domains row so SMTP
    /// RCPT resolves it (base's address activation historically only created
    /// the key; advanced creates the row). Idempotent.
    pub async fn ensure_agent_address_domain(
        &self,
        system_id: &str,
        email_address: &str,
    ) -> AppResult<()> {
        let (system_id, email_address) = (system_id.to_string(), email_address.to_string());
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call(move |conn| {
            conn.execute(
                "INSERT OR IGNORE INTO system_domains (id, system_id, domain_addr, webhook_url, webhook_secret, is_active, created_at, updated_at)
                 VALUES (?1, ?2, ?3, NULL, NULL, 1, ?4, ?4)",
                params![format!("addr-{}", email_address), system_id, email_address, now],
            )?;
            Ok(())
        }).await
    }

    /// Activation-safe key write: first activation inserts, a repeat
    /// activation rotates the existing (system_id, domain_addr) row in place.
    /// The old raw key is invalid immediately (key_hash replaced).
    pub async fn upsert_api_key(&self, params: ApiKeyParams<'_>) -> AppResult<i64> {
        let ApiKeyParams {
            system_id,
            email_address,
            key_hash,
            key_prefix,
            scopes,
            expires_at,
            category,
        } = params;
        let (system_id, email_address, key_hash, key_prefix) = (
            system_id.to_string(),
            email_address.to_string(),
            key_hash.to_string(),
            key_prefix.to_string(),
        );
        let scopes_json = serde_json::to_string(scopes)
            .map_err(|e| AppError::Internal(format!("serde_json::to_string failed: {e}")))?;
        let expires_at_owned = expires_at.map(String::from);
        let category = category.to_string();
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call(move |conn| {
            let id: i64 = conn.query_row(
                "INSERT INTO api_keys (system_id, domain_addr, key_hash, key_prefix, scopes, is_active, created_at, expires_at, last_used_at, category)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, NULL, ?8)
                 ON CONFLICT(system_id, domain_addr) DO UPDATE SET
                   key_hash = excluded.key_hash,
                   key_prefix = excluded.key_prefix,
                   scopes = excluded.scopes,
                   is_active = 1,
                   expires_at = excluded.expires_at,
                   last_used_at = NULL
                 RETURNING id",
                params![system_id, email_address, key_hash, key_prefix, scopes_json, now, expires_at_owned, category],
                |r| r.get(0),
            )?;
            Ok(id)
        }).await
    }

    pub async fn insert_api_key(&self, params: ApiKeyParams<'_>) -> AppResult<ApiKeyRecord> {
        let ApiKeyParams {
            system_id,
            email_address,
            key_hash,
            key_prefix,
            scopes,
            expires_at,
            category,
        } = params;
        let (system_id, email_address, key_hash, key_prefix) = (
            system_id.to_string(),
            email_address.to_string(),
            key_hash.to_string(),
            key_prefix.to_string(),
        );
        let scopes_json = serde_json::to_string(scopes)
            .map_err(|e| AppError::Internal(format!("serde_json::to_string failed: {e}")))?;
        let scopes_vec = scopes.to_vec();
        let expires_at_owned = expires_at.map(String::from);
        let category = category.to_string();
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO api_keys (system_id, domain_addr, key_hash, key_prefix, scopes, is_active, created_at, expires_at, last_used_at, category) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, NULL, ?8)",
                params![system_id, email_address, key_hash, key_prefix, scopes_json, now, expires_at_owned, category],
            )?;
            let id = conn.last_insert_rowid();
            Ok(ApiKeyRecord {
                id, system_id, email_address, key_hash, key_prefix,
                scopes: scopes_vec,
                is_active: true, created_at: now,
                expires_at: expires_at_owned, last_used_at: None,
                category,
                activation_code_hash: None,
                activation_expires_at: None,
                claimed_at: None,
            })
        }).await
    }

    pub async fn list_api_keys(&self) -> AppResult<Vec<ApiKeyRecord>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, system_id, domain_addr, key_hash, key_prefix, scopes, is_active, created_at, expires_at, last_used_at, category, activation_code_hash, activation_expires_at, claimed_at FROM api_keys",
            )?;
            let rows = stmt.query_map((), api_key_row)?;
            let mut results = Vec::new();
            for row in rows { results.push(row?); }
            Ok(results)
        }).await
    }

    pub async fn get_api_key(&self, id: i64) -> AppResult<Option<ApiKeyRecord>> {
        self.call(move |conn| {
            let row = conn.query_row(
                "SELECT id, system_id, domain_addr, key_hash, key_prefix, scopes, is_active, created_at, expires_at, last_used_at, category, activation_code_hash, activation_expires_at, claimed_at FROM api_keys WHERE id = ?1",
                params![id],
                api_key_row,
            ).optional()?;
            Ok(row)
        }).await
    }

    pub async fn update_api_key(
        &self,
        id: i64,
        scopes: Option<Vec<String>>,
        is_active: Option<bool>,
    ) -> AppResult<Option<ApiKeyRecord>> {
        let scopes_vec = scopes;
        self.call_tx(move |conn| {
            let current = conn.query_row(
                "SELECT id, system_id, domain_addr, key_hash, key_prefix, scopes, is_active, created_at, expires_at, last_used_at, category, activation_code_hash, activation_expires_at, claimed_at FROM api_keys WHERE id = ?1",
                params![id],
                api_key_row,
            ).optional()?;
            let mut record = match current { Some(r) => r, None => return Ok(None) };
            if let Some(s) = scopes_vec {
                record.scopes = s;
            }
            if let Some(a) = is_active { record.is_active = a; }
            let scopes_json = serde_json::to_string(&record.scopes).map_err(|e| AppError::Internal(format!("serde_json::to_string failed: {}", e)))?;
            conn.execute(
                "UPDATE api_keys SET scopes = ?1, is_active = ?2 WHERE id = ?3",
                params![scopes_json, record.is_active as i32, record.id],
            )?;
            Ok(Some(record))
        }).await
    }

    pub async fn delete_api_key(&self, id: i64) -> AppResult<()> {
        self.call(move |conn| {
            conn.execute("DELETE FROM api_keys WHERE id = ?1", params![id])?;
            Ok(())
        })
        .await
    }

    /// Align an existing key's category + scopes in place (2026-09-26).
    ///
    /// Used by bootstrap paths that must bring a legacy system-category admin key up
    /// to the platform-category shape: the raw key value is untouched, so the
    /// credential seal (`key_hash`) and every secret derived from the raw key keep working.
    /// Only `category` and `scopes` change.
    pub async fn update_api_key_category_and_scopes(
        &self,
        id: i64,
        category: &str,
        scopes: &[String],
    ) -> AppResult<()> {
        let (category, scopes) = (category.to_string(), scopes.to_vec());
        self.call(move |conn| {
            let scopes_json = serde_json::to_string(&scopes)
                .map_err(|e| AppError::Internal(format!("serde_json::to_string failed: {}", e)))?;
            conn.execute(
                "UPDATE api_keys SET category = ?1, scopes = ?2 WHERE id = ?3",
                params![category, scopes_json, id],
            )?;
            Ok(())
        })
        .await
    }

    /// Rotate an API key: update the key_hash and key_prefix.
    pub async fn rotate_api_key(
        &self,
        id: i64,
        new_key_hash: &str,
        new_key_prefix: &str,
    ) -> AppResult<Option<ApiKeyRecord>> {
        let (new_key_hash, new_key_prefix) = (new_key_hash.to_string(), new_key_prefix.to_string());
        self.call_tx(move |conn| {
            let current = conn.query_row(
                "SELECT id, system_id, domain_addr, key_hash, key_prefix, scopes, is_active, created_at, expires_at, last_used_at, category, activation_code_hash, activation_expires_at, claimed_at FROM api_keys WHERE id = ?1",
                params![id],
                api_key_row,
            ).optional()?;
            let mut record = match current { Some(r) => r, None => return Ok(None) };
            record.key_hash = new_key_hash;
            record.key_prefix = new_key_prefix;
            conn.execute(
                "UPDATE api_keys SET key_hash = ?1, key_prefix = ?2 WHERE id = ?3",
                params![record.key_hash, record.key_prefix, record.id],
            )?;
            Ok(Some(record))
        }).await
    }

    /// List API keys filtered by system_id and category.
    pub async fn list_api_keys_by_system(
        &self,
        system_id: &str,
        category: &str,
    ) -> AppResult<Vec<ApiKeyRecord>> {
        let (system_id, category) = (system_id.to_string(), category.to_string());
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, system_id, domain_addr, key_hash, key_prefix, scopes, is_active, created_at, expires_at, last_used_at, category, activation_code_hash, activation_expires_at, claimed_at FROM api_keys WHERE system_id = ?1 AND category = ?2",
            )?;
            let rows = stmt.query_map(params![system_id, category], api_key_row)?;
            let mut results = Vec::new();
            for row in rows { results.push(row?); }
            Ok(results)
        }).await
    }

    /// Look up an API key by email address.
    pub async fn get_api_key_by_email(&self, email: &str) -> AppResult<Option<ApiKeyRecord>> {
        let email = email.to_string();
        self.call(move |conn| {
            let row = conn.query_row(
                "SELECT id, system_id, domain_addr, key_hash, key_prefix, scopes, is_active, created_at, expires_at, last_used_at, category, activation_code_hash, activation_expires_at, claimed_at FROM api_keys WHERE domain_addr = ?1 AND is_active = 1 LIMIT 1",
                params![email],
                api_key_row,
            ).optional()?;
            Ok(row)
        }).await
    }

    /// Update `last_used_at` for an API key (best-effort observability).
    pub async fn touch_api_key_last_used(&self, id: i64) -> AppResult<()> {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call(move |conn| {
            conn.execute(
                "UPDATE api_keys SET last_used_at = ?1 WHERE id = ?2",
                params![now, id],
            )?;
            Ok(())
        })
        .await
    }

    /// D5: batch-flush accumulated `last_used_at` updates (one UPDATE per key,
    /// all in a single transaction). Returns the number of keys written.
    pub async fn flush_api_keys_last_used(&self, ids: &[i64]) -> AppResult<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let ids: Vec<i64> = ids.to_vec();
        // call_tx = BEGIN IMMEDIATE + commit — the batch is one atomic write.
        self.call_tx(move |tx| {
            for id in &ids {
                tx.execute(
                    "UPDATE api_keys SET last_used_at = ?1 WHERE id = ?2",
                    params![now, id],
                )
                .map_err(|e| AppError::Internal(format!("update last_used_at: {e}")))?;
            }
            Ok(ids.len())
        })
        .await
    }

    /// Candidate keys for signature verification, by caller identity.
    ///
    /// Identity is the key's `domain_addr` (address-scoped keys) or its
    /// `system_id` (system-level keys). It must be non-empty — the auth layer
    /// refuses empty identities before any database access (D1).
    ///
    /// The returned `key_hash` (= sha256 of the raw key) is the HMAC secret:
    /// the client derives the same value offline, so the raw key never
    /// crosses the wire (see docs/API-SIGNATURE-PROTOCOL.md).
    pub async fn list_api_keys_by_identity(&self, identity: &str) -> AppResult<Vec<ApiKeyRecord>> {
        let identity = identity.to_string();
        self.call(move |conn| {
            let mut results = Vec::new();
            // Fail closed: an empty identity matches no key. Without this
            // guard, `domain_addr = ''` / `system_id = ''` would match every
            // system-level key (their domain_addr is empty) — a full-table
            // scan by brute force. The auth layer already refuses empty
            // identities before any DB access; this is the second line.
            if identity.is_empty() {
                return Ok(results);
            }
            let mut stmt = conn.prepare(
                // D11: split the OR into two indexed lookups (UNION ALL) so each
                // half can SEARCH via idx_api_keys_lookup / idx_api_keys_system_id.
                "SELECT id, system_id, domain_addr, key_hash, key_prefix, scopes, is_active, created_at, expires_at, last_used_at, category, activation_code_hash, activation_expires_at, claimed_at FROM api_keys WHERE is_active = 1 AND (expires_at IS NULL OR expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) AND domain_addr = ?1
                 UNION ALL
                 SELECT id, system_id, domain_addr, key_hash, key_prefix, scopes, is_active, created_at, expires_at, last_used_at, category, activation_code_hash, activation_expires_at, claimed_at FROM api_keys WHERE is_active = 1 AND (expires_at IS NULL OR expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) AND system_id = ?1",
            )?;
            let rows = stmt.query_map(params![identity], api_key_row)?;
            for row in rows { results.push(row?); }
            Ok(results)
        }).await
    }

    /// Verify an API key hash exists and is active.
    /// Returns the full ApiKeyRecord if valid, None if invalid/expired/deactivated.
    pub async fn verify_api_key(&self, key_hash: &str) -> AppResult<Option<ApiKeyRecord>> {
        // stored material may be sealed ("v1:"): an equality lookup must try both the **sealed form** and the historical plaintext form (migration/rollback windows).
        let sealed = crate::core::api::seal::seal_if_loaded(key_hash);
        let key_hash = key_hash.to_string();
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call(move |conn| {
            let row = conn.query_row(
                // Use strftime with RFC 3339 format for date comparison.
                // datetime('now') produces "YYYY-MM-DD HH:MM:SS" (space-separated),
                // while expires_at may be stored in RFC 3339 with T separator,
                // which makes same-day comparison unreliable.
                "SELECT id, system_id, domain_addr, key_hash, key_prefix, scopes, is_active, created_at, expires_at, last_used_at, category, activation_code_hash, activation_expires_at, claimed_at FROM api_keys WHERE key_hash IN (?1, ?2) AND is_active = 1 AND (expires_at IS NULL OR expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) LIMIT 1",
                params![sealed.clone().unwrap_or_else(|| key_hash.clone()), key_hash],
                api_key_row,
            ).optional()?;
            if let Some(ref record) = row {
                // Update last_used_at on successful verification (best-effort)
                // Use Chrono RFC 3339 format consistent with created_at and other tables.
                let _ = conn.execute(
                    "UPDATE api_keys SET last_used_at = ?1 WHERE id = ?2",
                    params![now, record.id],
                );
            }
            Ok(row)
        }).await
    }

    /// Connection pool accessor for out-of-tree consumers that wrap this pool.
    /// Public interface: consumed by an out-of-tree build (raw SQL over the
    /// shared pool) — not dead code, the compiler just can't see it here.
    #[allow(dead_code)]
    pub fn raw_pool(&self) -> Pool<SqliteConnectionManager> {
        self.pool.clone()
    }

    /// Distinct bare domains of the current (single) system, excluding the
    /// built-in admin relay and address rows.
    pub async fn current_system_domains(&self) -> AppResult<Vec<(String, String)>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT system_id, domain_addr FROM system_domains
                 WHERE domain_addr NOT LIKE '%@%' AND domain_addr != 'admin.relay' AND is_active = 1
                 ORDER BY domain_addr",
            )?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push((row.get(0)?, row.get(1)?));
            }
            Ok(out)
        })
        .await
    }

    // ── Activation Codes ──────────────────────────────────────────────

    /// Insert a new activation code. Returns the row ID.
    #[allow(clippy::too_many_arguments)] // explicit parameter list is deliberate: internal constructor/handler API
    pub async fn insert_activation_code(
        &self,
        code_hash: &str,
        code_prefix: &str,
        code_type: &str,
        system_id: &str,
        domain: &str,
        email_address: &str,
        expires_at: Option<&str>,
    ) -> AppResult<i64> {
        let (code_hash, code_prefix, code_type, system_id, domain, email_address) = (
            code_hash.to_string(),
            code_prefix.to_string(),
            code_type.to_string(),
            system_id.to_string(),
            domain.to_string(),
            email_address.to_string(),
        );
        let expires = expires_at.map(|s| s.to_string());
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO activation_codes (code_hash, code_prefix, code_type, system_id, domain, email_address, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![code_hash, code_prefix, code_type, system_id, domain, email_address, expires, now],
            )?;
            Ok(conn.last_insert_rowid())
        }).await
    }

    /// Look up an unclaimed, non-frozen, non-expired activation code.
    /// Returns (system_id, email_address) if valid, or None.
    pub async fn lookup_activation_code(
        &self,
        code_hash: &str,
    ) -> AppResult<Option<(String, String)>> {
        let code_hash = code_hash.to_string();
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT system_id, email_address FROM activation_codes
                 WHERE code_hash = ?1 AND claimed = 0 AND is_frozen = 0
                 AND (expires_at IS NULL OR expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now'))",
            )?;
            let mut rows = stmt.query(params![code_hash])?;
            if let Some(row) = rows.next()? {
                Ok(Some((
                    row.get(0)?,
                    row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                )))
            } else {
                Ok(None)
            }
        })
        .await
    }

    /// Full metadata for preflight (does NOT consume the code).
    pub async fn lookup_activation_code_meta(
        &self,
        code_hash: &str,
    ) -> AppResult<Option<(String, String, String, String, bool, Option<String>, bool)>> {
        let code_hash = code_hash.to_string();
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT code_type, system_id, domain, COALESCE(email_address,''), claimed, expires_at, is_frozen
                 FROM activation_codes WHERE code_hash = ?1",
            )?;
            let mut rows = stmt.query(params![code_hash])?;
            if let Some(row) = rows.next()? {
                Ok(Some((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get::<_, i64>(4)? != 0,
                    row.get(5)?,
                    row.get::<_, i64>(6)? != 0,
                )))
            } else {
                Ok(None)
            }
        })
        .await
    }

    /// Mark an activation code as claimed.
    /// Returns true if the claim succeeded (code existed and was unclaimed),
    /// false if the code was already claimed or no longer present.
    pub async fn claim_activation_code(
        &self,
        code_hash: &str,
        claimed_by: &str,
    ) -> AppResult<bool> {
        let (code_hash, claimed_by) = (code_hash.to_string(), claimed_by.to_string());
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.call(move |conn| {
            let affected = conn.execute(
                "UPDATE activation_codes SET claimed = 1, claimed_at = ?2, claimed_by = ?3
                 WHERE code_hash = ?1 AND claimed = 0",
                params![code_hash, now, claimed_by],
            )?;
            Ok(affected == 1)
        })
        .await
    }

    /// Delete an activation code after use (codes are single-use, no accumulation).
    pub async fn delete_activation_code(&self, code_hash: &str) -> AppResult<()> {
        let code_hash = code_hash.to_string();
        self.call(move |conn| {
            conn.execute(
                "DELETE FROM activation_codes WHERE code_hash = ?1",
                params![code_hash],
            )?;
            Ok(())
        })
        .await
    }

    /// Record the applicant's email on a self-service applied code
    /// (written at apply time, before redemption). The applicant becomes the
    /// address's default manager (safety officer) when the code is activated —
    /// mirroring the admin registration path, where the manager is resolved and
    /// bound at registration. Column name matches the advanced gateway's
    /// activation-code structure (`applicant_email`) so both editions share the
    /// same activation-code schema.
    pub async fn set_activation_code_applicant(
        &self,
        code_hash: &str,
        applicant_email: &str,
    ) -> AppResult<()> {
        let (code_hash, applicant_email) = (code_hash.to_string(), applicant_email.to_string());
        self.call(move |conn| {
            conn.execute(
                "UPDATE activation_codes SET applicant_email = ?2 WHERE code_hash = ?1",
                params![code_hash, applicant_email],
            )?;
            Ok(())
        })
        .await
    }

    /// Read the applicant's email bound to a self-service applied code.
    /// `None` for admin/batch codes (no applicant recorded).
    pub async fn get_activation_code_applicant(
        &self,
        code_hash: &str,
    ) -> AppResult<Option<String>> {
        let code_hash = code_hash.to_string();
        self.call(move |conn| {
            let v: Option<String> = conn
                .query_row(
                    "SELECT COALESCE(applicant_email, '') FROM activation_codes WHERE code_hash = ?1",
                    params![code_hash],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(v.filter(|s| !s.is_empty()))
        })
        .await
    }

    /// Insert the applicant's immutable email->name binding once; return the
    /// previously bound name when the email already exists. Shared by the
    /// base and advanced self-application flows.
    pub async fn upsert_applicant(&self, email: &str, name: &str) -> AppResult<Option<String>> {
        let email = email.trim().to_lowercase();
        let name = name.to_string();
        self.call_tx(move |conn| {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT name FROM applicants WHERE email = ?1",
                    params![email],
                    |row| row.get(0),
                )
                .optional()?;
            if existing.is_none() {
                conn.execute(
                    "INSERT INTO applicants (email, name) VALUES (?1, ?2)",
                    params![email, name],
                )?;
            }
            Ok(existing)
        })
        .await
    }

    pub async fn get_applicant_name(&self, email: &str) -> AppResult<Option<String>> {
        let email = email.trim().to_lowercase();
        self.call(move |conn| {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT name FROM applicants WHERE email = ?1",
                    params![email],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(existing)
        })
        .await
    }

    // Pending deliveries (pull mode — aimail-bridge long-poll)
    pub async fn insert_pending_delivery(
        &self,
        system_id: &str,
        domain_addr: &str,
        email: &str,
        headers_json: &str,
        payload_json: &str,
    ) -> AppResult<i64> {
        let sid = system_id.to_string();
        let da = domain_addr.to_string();
        let em = email.to_string();
        let hdrs = headers_json.to_string();
        let pl = payload_json.to_string();
        self.call_tx(move |tx| {
            let owner_generation: Option<(String, i64)> = tx
                .query_row(
                    "SELECT owner_host_id, mailbox_generation FROM aimail_client_addresses
                     WHERE lower(address)=lower(?1) AND owner_host_id IS NOT NULL",
                    params![em],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((owner, _)) = owner_generation.as_ref() {
                let fenced: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM host_retirements WHERE host_id = ?1",
                        params![owner],
                        |r| r.get(0),
                    )
                    .optional()?;
                if fenced.is_some() {
                    return Err(crate::core::errors::AppError::Conflict(
                        "host_retired".into(),
                    ));
                }
            }
            let (owner, generation) = owner_generation
                .map(|(owner, generation)| (Some(owner), Some(generation)))
                .unwrap_or((None, None));
            tx.execute(
                "INSERT INTO pending_deliveries
                    (system_id, domain_addr, email, headers, payload, owner_host_id, mailbox_generation)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, COALESCE(?7, 1))",
                params![sid, da, em, hdrs, pl, owner, generation],
            )?;
            Ok(tx.last_insert_rowid())
        }).await
    }

    /// Count pending-delivery rows whose payload references `mail_id`
    /// (the pull payload carries the source mail id as top-level `mail_id`).
    pub async fn count_pending_for_mail_id(&self, mail_id: &str) -> AppResult<i64> {
        let mid = mail_id.to_string();
        self.call(move |conn| {
            let n: i64 = conn.query_row(
                "SELECT COUNT(*) FROM pending_deliveries WHERE json_extract(payload, '$.mail_id') = ?1",
                params![mid],
                |r| r.get(0),
            )?;
            Ok(n)
        })
        .await
    }

    pub async fn list_pending_deliveries(
        &self,
        system_id: &str,
        limit: i64,
        domains: Option<&[String]>,
    ) -> AppResult<Vec<PendingDeliveryRecord>> {
        let sid = system_id.to_string();
        let domain_filter = domains.map(|d| d.to_vec());
        self.call(move |conn| {
            let mut sql =
                "SELECT id, system_id, domain_addr, email, headers, payload, status, created_at
                 FROM pending_deliveries
                 WHERE system_id = ?1 AND cancelled_at IS NULL AND (owner_host_id IS NULL OR NOT EXISTS (SELECT 1 FROM host_retirements h WHERE h.host_id = pending_deliveries.owner_host_id))"
                    .to_string();
            if let Some(ref domains) = domain_filter {
                if !domains.is_empty() {
                    let mut conditions: Vec<String> = Vec::new();
                    for _ in domains.iter() {
                        // Parameterized LIKE: value is bound, never interpolated
                        // (AUDIT-1 P1-1: raw format! allowed SQL injection via
                        // malicious domain strings from authenticated clients).
                        // Placeholders: ?1=system_id, ?2=limit, ?3+ = LIKE values.
                        conditions.push(format!("domain_addr LIKE ?{}", conditions.len() + 3));
                    }
                    sql.push_str(&format!(" AND ({})", conditions.join(" OR ")));
                }
            }
            sql.push_str(" ORDER BY created_at ASC LIMIT ?2");
            let mut stmt = conn.prepare(&sql)?;
            // Build param list: system_id, limit, then one LIKE value per domain
            let mut params: Vec<Box<dyn rusqlite::types::ToSql>> =
                vec![Box::new(sid.clone()), Box::new(limit)];
            if let Some(ref domains) = domain_filter {
                for d in domains.iter() {
                    params.push(Box::new(format!("%@{}", d)));
                }
            }
            let rows = stmt.query_map(
                rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())),
                |r| {
                    Ok(PendingDeliveryRecord {
                        id: r.get(0)?,
                        system_id: r.get(1)?,
                        domain_addr: r.get(2)?,
                        email: r.get(3)?,
                        headers: r.get(4)?,
                        payload: r.get(5)?,
                        status: r.get(6)?,
                        created_at: r.get(7)?,
                    })
                },
            )?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(crate::core::errors::AppError::from)
        })
        .await
    }

    /// Agent-scoped pending query: rows for ONE (system_id, email) only.
    /// Email-dimension query: the isolation key must match the storage filter
    /// exactly (§2.5: scope IS the range; a key can only ever see its own
    /// address).
    pub async fn list_pending_by_email(
        &self,
        system_id: &str,
        email: &str,
        limit: i64,
    ) -> AppResult<Vec<PendingDeliveryRecord>> {
        let (sid, e) = (system_id.to_string(), email.to_string());
        let lim = limit.clamp(1, 200);
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, system_id, domain_addr, email, headers, payload, status, created_at
                 FROM pending_deliveries
                 WHERE system_id = ?1 AND email = ?2 AND status = 'pending'
                   AND cancelled_at IS NULL
                   AND (owner_host_id IS NULL OR NOT EXISTS (SELECT 1 FROM host_retirements h WHERE h.host_id = pending_deliveries.owner_host_id))
                 ORDER BY id ASC LIMIT ?3",
            )?;
            let rows = stmt
                .query_map(rusqlite::params![sid, e, lim], |r| {
                    Ok(PendingDeliveryRecord {
                        id: r.get(0)?,
                        system_id: r.get(1)?,
                        domain_addr: r.get(2)?,
                        email: r.get(3)?,
                        headers: r.get(4)?,
                        payload: r.get(5)?,
                        status: r.get(6)?,
                        created_at: r.get(7)?,
                    })
                })?
                .filter_map(|r| r.ok())
                .collect();
            Ok(rows)
        })
        .await
    }

    /// AimailClientId aggregation: pending rows for every address owned by the
    /// local AIMail Client instance. The join is on BOTH address and system id
    /// so a coincidentally same-named address in another system is excluded.
    /// Like [`Self::list_pending_for_aimail_client`], but bounded by BYTES as well as rows.
    ///
    /// A stream materialises whatever it is about to hand the client, so the connect-time snapshot
    /// is the one place where "20 rows" can mean hundreds of megabytes (20 × up to
    /// `smtp.max_message_size`). `byte_budget` caps what one stream may pull in: rows are taken in
    /// id order until the accumulated `payload + headers` would exceed it, and always at least one
    /// row so an oversized mail still moves. Everything left is still pending in the store — it
    /// arrives on the next tick, so no mail is dropped by this budget.
    pub async fn list_pending_for_aimail_client_budgeted(
        &self,
        aimail_client_id: &str,
        limit: i64,
        byte_budget: usize,
    ) -> AppResult<Vec<PendingDeliveryRecord>> {
        let id = aimail_client_id.to_string();
        let lim = limit.clamp(1, 200);
        let budget = byte_budget;
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT p.id, p.system_id, p.domain_addr, p.email, p.headers, p.payload,
                        p.status, p.created_at
                 FROM pending_deliveries p
                 JOIN aimail_client_addresses a
                   ON a.address = p.email AND a.system_id = p.system_id
                 JOIN address_workspace_binding b
                   ON b.email_address = lower(a.address)
                 WHERE a.aimail_client_id = ?1
                   AND p.status = 'pending' AND p.cancelled_at IS NULL
                   AND (p.owner_host_id IS NULL OR NOT EXISTS (SELECT 1 FROM host_retirements h WHERE h.host_id = p.owner_host_id))
                   AND a.host_id <> ''
                   AND b.state = 'active'
                   AND b.holder_host_id = a.host_id
                   AND (b.valid_until IS NULL
                        OR b.valid_until > strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                 ORDER BY p.id ASC LIMIT ?2",
            )?;
            let mut rows = stmt.query(rusqlite::params![id, lim])?;
            let mut out: Vec<PendingDeliveryRecord> = Vec::new();
            let mut used = 0usize;
            while let Some(row) = rows.next()? {
                let rec = PendingDeliveryRecord {
                    id: row.get(0)?,
                    system_id: row.get(1)?,
                    domain_addr: row.get(2)?,
                    email: row.get(3)?,
                    headers: row.get(4)?,
                    payload: row.get(5)?,
                    status: row.get(6)?,
                    created_at: row.get(7)?,
                };
                let size = rec.payload.len() + rec.headers.len();
                // `budget == 0` keeps the historical count-only behaviour.
                if budget > 0 && !out.is_empty() && used + size > budget {
                    break; // this row stays pending and comes on the next tick
                }
                used += size;
                out.push(rec);
            }
            Ok(out)
        })
        .await
    }

    pub async fn list_pending_for_aimail_client(
        &self,
        aimail_client_id: &str,
        limit: i64,
    ) -> AppResult<Vec<PendingDeliveryRecord>> {
        let id = aimail_client_id.to_string();
        let lim = limit.clamp(1, 200);
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT p.id, p.system_id, p.domain_addr, p.email, p.headers, p.payload,
                        p.status, p.created_at
                 FROM pending_deliveries p
                 JOIN aimail_client_addresses a
                   ON a.address = p.email AND a.system_id = p.system_id
                 JOIN address_workspace_binding b
                   ON b.email_address = lower(a.address)
                 WHERE a.aimail_client_id = ?1
                   AND p.status = 'pending' AND p.cancelled_at IS NULL
                   AND (p.owner_host_id IS NULL OR NOT EXISTS (SELECT 1 FROM host_retirements h WHERE h.host_id = p.owner_host_id))
                   AND a.host_id <> ''
                   AND b.state = 'active'
                   AND b.holder_host_id = a.host_id
                   AND (b.valid_until IS NULL
                        OR b.valid_until > strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                 ORDER BY p.id ASC LIMIT ?2",
            )?;
            let rows = stmt
                .query_map(rusqlite::params![id, lim], |r| {
                    Ok(PendingDeliveryRecord {
                        id: r.get(0)?,
                        system_id: r.get(1)?,
                        domain_addr: r.get(2)?,
                        email: r.get(3)?,
                        headers: r.get(4)?,
                        payload: r.get(5)?,
                        status: r.get(6)?,
                        created_at: r.get(7)?,
                    })
                })?
                .filter_map(|r| r.ok())
                .collect();
            Ok(rows)
        })
        .await
    }

    /// Frozen 04 HostSession owner-scoped pull: only current-generation owner memberships
    /// are visible; cancelled/quarantined/legacy-ownerless rows are excluded.
    pub async fn list_pending_for_owner_budgeted(
        &self,
        owner_host_id: &str,
        limit: i64,
        byte_budget: usize,
    ) -> AppResult<Vec<PendingDeliveryRecord>> {
        let owner = owner_host_id.to_string();
        let lim = limit.clamp(1, 200);
        let budget = byte_budget;
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT p.id, p.system_id, p.domain_addr, p.email, p.headers, p.payload,
                        p.status, p.created_at
                 FROM pending_deliveries p
                 JOIN aimail_client_addresses a
                   ON lower(a.address)=lower(p.email) AND a.system_id = p.system_id
                 JOIN address_workspace_binding b
                   ON b.email_address = lower(a.address)
                 WHERE a.owner_host_id = ?1 AND b.owner_host_id = ?1
                   AND p.owner_host_id = ?1
                   AND p.status = 'pending' AND p.cancelled_at IS NULL
                   AND (p.owner_host_id IS NULL OR NOT EXISTS (SELECT 1 FROM host_retirements h WHERE h.host_id = p.owner_host_id))
                   AND p.mailbox_generation = a.mailbox_generation
                   AND a.mailbox_generation = b.mailbox_generation
                   AND b.mailbox_state = 'active' AND b.mailbox_reset_required = 0
                   AND b.state = 'active' AND b.holder_host_id = a.host_id
                   AND (b.valid_until IS NULL
                        OR b.valid_until > strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                 ORDER BY p.id ASC LIMIT ?2",
            )?;
            let mut rows = stmt.query(rusqlite::params![owner, lim])?;
            let mut out: Vec<PendingDeliveryRecord> = Vec::new();
            let mut used = 0usize;
            while let Some(row) = rows.next()? {
                let rec = PendingDeliveryRecord {
                    id: row.get(0)?,
                    system_id: row.get(1)?,
                    domain_addr: row.get(2)?,
                    email: row.get(3)?,
                    headers: row.get(4)?,
                    payload: row.get(5)?,
                    status: row.get(6)?,
                    created_at: row.get(7)?,
                };
                let size = rec.payload.len() + rec.headers.len();
                if budget > 0 && !out.is_empty() && used + size > budget {
                    break;
                }
                used += size;
                out.push(rec);
            }
            Ok(out)
        })
        .await
    }

    pub async fn list_pending_for_owner(
        &self,
        owner_host_id: &str,
        limit: i64,
    ) -> AppResult<Vec<PendingDeliveryRecord>> {
        let owner = owner_host_id.to_string();
        let lim = limit.clamp(1, 200);
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT p.id, p.system_id, p.domain_addr, p.email, p.headers, p.payload,
                        p.status, p.created_at
                 FROM pending_deliveries p
                 JOIN aimail_client_addresses a
                   ON lower(a.address)=lower(p.email) AND a.system_id = p.system_id
                 JOIN address_workspace_binding b
                   ON b.email_address = lower(a.address)
                 WHERE a.owner_host_id = ?1 AND b.owner_host_id = ?1
                   AND p.owner_host_id = ?1
                   AND p.status = 'pending' AND p.cancelled_at IS NULL
                   AND (p.owner_host_id IS NULL OR NOT EXISTS (SELECT 1 FROM host_retirements h WHERE h.host_id = p.owner_host_id))
                   AND p.mailbox_generation = a.mailbox_generation
                   AND a.mailbox_generation = b.mailbox_generation
                   AND b.mailbox_state = 'active' AND b.mailbox_reset_required = 0
                   AND b.state = 'active' AND b.holder_host_id = a.host_id
                 ORDER BY p.id ASC LIMIT ?2",
            )?;
            let rows = stmt
                .query_map(rusqlite::params![owner, lim], |r| {
                    Ok(PendingDeliveryRecord {
                        id: r.get(0)?,
                        system_id: r.get(1)?,
                        domain_addr: r.get(2)?,
                        email: r.get(3)?,
                        headers: r.get(4)?,
                        payload: r.get(5)?,
                        status: r.get(6)?,
                        created_at: r.get(7)?,
                    })
                })?
                .filter_map(|r| r.ok())
                .collect();
            Ok(rows)
        })
        .await
    }

    pub async fn ack_pending_for_owner(
        &self,
        owner_host_id: &str,
        ids: &[i64],
    ) -> AppResult<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let owner = owner_host_id.to_string();
        let id_list = ids.to_vec();
        self.call(move |conn| {
            let placeholders: Vec<String> =
                (2..=id_list.len() + 1).map(|i| format!("?{}", i)).collect();
            let sql = format!(
                "DELETE FROM pending_deliveries
                 WHERE id IN ({})
                   AND owner_host_id = ?1
                   AND status = 'pending' AND cancelled_at IS NULL",
                placeholders.join(",")
            );
            let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = vec![Box::new(owner)];
            for id in id_list.iter() {
                params.push(Box::new(*id));
            }
            let refs: Vec<&dyn rusqlite::types::ToSql> =
                params.iter().map(|p| p.as_ref()).collect();
            Ok(conn.execute(&sql, refs.as_slice())?)
        })
        .await
    }

    /// AimailClientId-scoped ack: only rows whose address is owned by this
    /// AIMail Client instance can be deleted.
    pub async fn ack_pending_for_aimail_client(
        &self,
        aimail_client_id: &str,
        ids: &[i64],
    ) -> AppResult<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let id = aimail_client_id.to_string();
        let id_list = ids.to_vec();
        self.call(move |conn| {
            let placeholders: Vec<String> =
                (2..=id_list.len() + 1).map(|i| format!("?{}", i)).collect();
            let sql = format!(
                "DELETE FROM pending_deliveries
                 WHERE id IN ({})
                   AND EXISTS (
                     SELECT 1 FROM aimail_client_addresses a
                     WHERE a.aimail_client_id = ?1
                       AND a.address = pending_deliveries.email
                       AND a.system_id = pending_deliveries.system_id
                   )",
                placeholders.join(",")
            );
            let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = vec![Box::new(id)];
            for id in id_list.iter() {
                params.push(Box::new(*id));
            }
            let param_refs: Vec<&dyn rusqlite::types::ToSql> =
                params.iter().map(|p| p.as_ref()).collect();
            let n = conn.execute(&sql, param_refs.as_slice())?;
            Ok(n)
        })
        .await
    }

    /// Agent-scoped ack: delete ONLY rows whose (system_id, email) match —
    /// cross-address ids affect 0 rows (ownership check: ids outside the
    /// (system_id, email) scope are simply not matched).
    pub async fn ack_pending_by_email(
        &self,
        system_id: &str,
        email: &str,
        ids: &[i64],
    ) -> AppResult<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let (sid, e) = (system_id.to_string(), email.to_string());
        let id_list = ids.to_vec();
        self.call(move |conn| {
            let placeholders: Vec<String> =
                (1..=id_list.len() + 2).map(|i| format!("?{}", i)).collect();
            let sql = format!(
                "DELETE FROM pending_deliveries WHERE system_id = ?1 AND email = ?2 AND id IN ({})",
                placeholders.join(",")
            );
            let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = vec![Box::new(sid), Box::new(e)];
            for id in id_list.iter() {
                params.push(Box::new(*id));
            }
            let param_refs: Vec<&dyn rusqlite::types::ToSql> =
                params.iter().map(|p| p.as_ref()).collect();
            let n = conn.execute(&sql, param_refs.as_slice())?;
            Ok(n)
        })
        .await
    }

    /// System/bridge-scoped ack: delete rows by id, RESTRICTED to the
    /// calling key's own system (identity from auth, never from the
    /// request body) — cross-system ids affect 0 rows.
    pub async fn ack_deliveries(&self, system_id: &str, ids: &[i64]) -> AppResult<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let sid = system_id.to_string();
        let id_list = ids.to_vec();
        self.call(move |conn| {
            let placeholders: Vec<String> =
                (2..=id_list.len() + 1).map(|i| format!("?{}", i)).collect();
            let sql = format!(
                "DELETE FROM pending_deliveries WHERE system_id = ?1 AND id IN ({})",
                placeholders.join(",")
            );
            let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = vec![Box::new(sid)];
            for id in id_list.iter() {
                params.push(Box::new(*id));
            }
            let param_refs: Vec<&dyn rusqlite::types::ToSql> =
                params.iter().map(|p| p.as_ref()).collect();
            let n = conn.execute(&sql, param_refs.as_slice())?;
            Ok(n)
        })
        .await
    }

    pub async fn cleanup_deliveries(&self, ttl_hours: u64) -> AppResult<()> {
        let ttl = ttl_hours as i64;
        let delivered_cutoff = format!("-{} days", DELIVERED_AUDIT_RETENTION_DAYS);
        self.call(move |conn| {
            // Clean delivered entries older than the audit retention window
            conn.execute(
                "DELETE FROM pending_deliveries WHERE status = 'delivered' AND created_at < datetime('now', ?1)",
                [&delivered_cutoff],
            )?;
            // Clean stale pending entries older than configured TTL
            let ttl_sql = format!("-{} hours", ttl);
            let deleted = conn.execute(
                "DELETE FROM pending_deliveries WHERE status = 'pending' AND created_at < datetime('now', ?1)",
                [&ttl_sql],
            )?;
            if deleted > 0 {
                tracing::info!(count = deleted, ttl_hours = ttl_hours,
                    "Cleaned stale pending deliveries");
            }
            Ok(())
        }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_db() -> Database {
        temp_db_with_path().0
    }

    fn temp_db_with_path() -> (Database, std::path::PathBuf) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("aimailgw-test-{}", ts));
        std::fs::create_dir_all(&dir).unwrap();
        // Database::open expects the SQLite FILE path (like main.rs passes
        // config.storage.db_path() = <dir>/aimail.db), not a directory.
        let path = dir.join("aimail.db");
        let db = Database::open(&path, 4, None).unwrap();
        (db, path)
    }

    /// Unique on-disk SQLite file with only the given DDL (raw rusqlite, so
    /// Database::open's migration path is what under test).
    fn scratch_db_with_ddl(ddl: &str) -> (std::path::PathBuf, rusqlite::Connection) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("aimailgw-legacy-{}", ts));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("aimail.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(ddl).unwrap();
        (path, conn)
    }

    fn table_names(conn: &rusqlite::Connection) -> Vec<String> {
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
            .unwrap();
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows
    }

    fn activation_code_columns(conn: &rusqlite::Connection) -> Vec<String> {
        let mut stmt = conn.prepare("PRAGMA table_info(activation_codes)").unwrap();
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows
    }

    /// The advanced gateway's activation-code structure — base must stay
    /// column-for-column identical (the whole point of the V2 cleanup).
    const ADVANCED_ACTIVATION_COLUMNS: &[&str] = &[
        "id",
        "code_hash",
        "code_prefix",
        "code_cipher",
        "code_type",
        "product_id",
        "system_id",
        "domain",
        "email_address",
        "applicant_email",
        "address_validity_days",
        "claimed",
        "claimed_at",
        "claimed_by",
        "expires_at",
        "is_frozen",
        "is_shipped",
        "created_by",
        "created_at",
        "owner_host_id",
        "mailbox_generation",
        "revoked_at",
    ];

    /// Column SET parity (not physical order): legacy databases gain the
    /// column via ADD COLUMN (appended), while fresh ones carry it in the
    /// CREATE TABLE — both editions do the same, so order is a physical
    /// artifact; the invariant is "same 18 columns, no more no less".
    fn assert_advanced_aligned(conn: &rusqlite::Connection) {
        let mut got = activation_code_columns(conn);
        let mut want: Vec<String> = ADVANCED_ACTIVATION_COLUMNS
            .iter()
            .map(|s| s.to_string())
            .collect();
        got.sort();
        want.sort();
        assert_eq!(
            got, want,
            "activation_codes must match the advanced column structure exactly"
        );
    }

    #[tokio::test]
    async fn fresh_db_has_advanced_activation_schema_and_no_fixture_tables() {
        let (db, _path) = temp_db_with_path();
        db.call(|conn| {
            let tables = table_names(conn);
            assert!(
                !tables.contains(&"email_verifications".to_string()),
                "email_verifications must not exist (in-process verification instead)"
            );
            assert!(
                !tables.contains(&"mock_inbox".to_string()),
                "mock_inbox must not exist (test fixtures live in files, not the product DB)"
            );
            assert!(tables.contains(&"aimail_client_addresses".to_string()));
            assert_advanced_aligned(conn);
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn v1_0_10_db_converges_on_open() {
        // v1.0.10 shape: requester_email column + the two fixture tables.
        let (path, seed) = scratch_db_with_ddl(
            "CREATE TABLE activation_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code_hash TEXT NOT NULL UNIQUE, code_prefix TEXT NOT NULL,
                code_cipher TEXT,
                code_type TEXT NOT NULL CHECK(code_type IN ('address','product')),
                product_id TEXT, system_id TEXT,
                domain TEXT, email_address TEXT,
                requester_email TEXT,
                claimed INTEGER NOT NULL DEFAULT 0,
                claimed_at TEXT, claimed_by TEXT, expires_at TEXT,
                is_frozen INTEGER NOT NULL DEFAULT 0,
                is_shipped INTEGER NOT NULL DEFAULT 0,
                created_by TEXT,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            INSERT INTO activation_codes (code_hash, code_prefix, code_type, email_address, requester_email)
            VALUES ('h1', 'addr-', 'address', 'a@x.test', 'old-applicant@x.test');
            CREATE TABLE email_verifications (email TEXT PRIMARY KEY);
            CREATE TABLE mock_inbox (id INTEGER PRIMARY KEY);
            CREATE TABLE _schema_version (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL);
            INSERT INTO _schema_version (id, version) VALUES (1, 2);",
        );
        // Pre-seed a row in the fixture tables: dropping them is expected.
        seed.execute("INSERT INTO mock_inbox (id) VALUES (1)", [])
            .unwrap();
        drop(seed);

        assert!(
            Database::open(&path, 4, None).is_err(),
            "frozen v2 is fresh-only and must reject a legacy schema shape"
        );
    }

    #[tokio::test]
    async fn pre_1_0_10_db_gains_applicant_column_on_open() {
        // 1.0.0 baseline shape: no requester/applicant column at all.
        let (path, _seed) = scratch_db_with_ddl(
            "CREATE TABLE activation_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code_hash TEXT NOT NULL UNIQUE, code_prefix TEXT NOT NULL,
                code_cipher TEXT,
                code_type TEXT NOT NULL CHECK(code_type IN ('address','product')),
                product_id TEXT, system_id TEXT,
                domain TEXT, email_address TEXT,
                claimed INTEGER NOT NULL DEFAULT 0,
                claimed_at TEXT, claimed_by TEXT, expires_at TEXT,
                is_frozen INTEGER NOT NULL DEFAULT 0,
                is_shipped INTEGER NOT NULL DEFAULT 0,
                created_by TEXT,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            CREATE TABLE _schema_version (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL);
            INSERT INTO _schema_version (id, version) VALUES (1, 2);",
        );
        drop(_seed);

        assert!(
            Database::open(&path, 4, None).is_err(),
            "frozen v2 is fresh-only and must reject a legacy schema shape"
        );
    }

    #[tokio::test]
    async fn pending_domains_filter_is_parameterized() {
        // AUDIT-1 P1-1: a malicious domain string must be treated as a literal
        // LIKE pattern, never spliced into SQL.
        let db = temp_db();
        db.insert_pending_delivery("sys1", "agent@good.test", "agent@good.test", "{}", "{}")
            .await
            .unwrap();
        db.insert_pending_delivery("sys1", "agent@evil.com", "agent@evil.com", "{}", "{}")
            .await
            .unwrap();

        // Injection attempt: closes the LIKE, ORs a tautology, comments out the rest.
        let evil = "x' OR '1'='1";
        let rows = db
            .list_pending_deliveries("sys1", 50, Some(&[evil.to_string()]))
            .await
            .unwrap();
        // No rows match the literal pattern "%@x' OR '1'='1" → empty.
        assert!(rows.is_empty(), "injection must not return rows");

        // Normal filter still works.
        let rows = db
            .list_pending_deliveries("sys1", 50, Some(&["good.test".to_string()]))
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].email, "agent@good.test");
    }

    #[tokio::test]
    async fn list_pending_by_email_isolates_to_one_address() {
        let db = temp_db();
        db.insert_pending_delivery("sys1", "a@x.test", "a@x.test", "{}", "{}")
            .await
            .unwrap();
        db.insert_pending_delivery("sys1", "b@x.test", "b@x.test", "{}", "{}")
            .await
            .unwrap();
        db.insert_pending_delivery("sys2", "a@x.test", "a@x.test", "{}", "{}")
            .await
            .unwrap();

        // Same email under a DIFFERENT system is invisible.
        let rows = db
            .list_pending_by_email("sys1", "a@x.test", 200)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].system_id, "sys1");
        assert_eq!(rows[0].email, "a@x.test");

        // Other address of the same system is invisible.
        let rows = db
            .list_pending_by_email("sys1", "b@x.test", 200)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].email, "b@x.test");

        // No row ⇒ empty, no error.
        let rows = db
            .list_pending_by_email("sys1", "nobody@x.test", 200)
            .await
            .unwrap();
        assert!(rows.is_empty());
    }

    #[tokio::test]
    async fn ack_pending_by_email_only_deletes_matching_address() {
        let db = temp_db();
        let id_a = db
            .insert_pending_delivery("sys1", "a@x.test", "a@x.test", "{}", "{}")
            .await
            .unwrap();
        let id_b = db
            .insert_pending_delivery("sys1", "b@x.test", "b@x.test", "{}", "{}")
            .await
            .unwrap();
        let id_a_sys2 = db
            .insert_pending_delivery("sys2", "a@x.test", "a@x.test", "{}", "{}")
            .await
            .unwrap();

        // Cross-address ids affect 0 rows (ownership check §2.5).
        let n = db
            .ack_pending_by_email("sys1", "a@x.test", &[id_b, id_a_sys2])
            .await
            .unwrap();
        assert_eq!(n, 0, "cross-address/cross-system ids must not delete");
        let remaining = db
            .list_pending_by_email("sys1", "a@x.test", 200)
            .await
            .unwrap();
        assert_eq!(remaining.len(), 1, "own row must survive");

        // Own id deletes exactly 1.
        let n = db
            .ack_pending_by_email("sys1", "a@x.test", &[id_a])
            .await
            .unwrap();
        assert_eq!(n, 1);
        let remaining = db
            .list_pending_by_email("sys1", "a@x.test", 200)
            .await
            .unwrap();
        assert!(remaining.is_empty());

        // Empty ids short-circuits to 0.
        assert_eq!(
            db.ack_pending_by_email("sys1", "a@x.test", &[])
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn active_domain_query_excludes_deactivated() {
        // AUDIT-1 P2-4
        let db = temp_db();
        db.insert_system_domain("d1", "sys1", "active.test", Some("http://a"), None)
            .await
            .unwrap();
        db.insert_system_domain("d2", "sys1", "dead.test", Some("http://d"), None)
            .await
            .unwrap();
        db.update_system_domain("d2", None, None, Some(false))
            .await
            .unwrap();

        assert!(db
            .get_active_system_domain_by_domain("active.test")
            .await
            .unwrap()
            .is_some());
        assert!(db
            .get_active_system_domain_by_domain("dead.test")
            .await
            .unwrap()
            .is_none());
    }

    /// REGRESSION (cache invalidation): a write must evict the positive domain
    /// lookup cache, otherwise readers keep seeing the PRE-update row for up to
    /// the 30s TTL. Measured production symptom: after `PUT is_active=false`
    /// the probe still answered `{exists:true, valid:true}` until t+30.1s.
    #[tokio::test]
    async fn update_system_domain_is_visible_immediately_after_write() {
        let db = temp_db();
        db.insert_system_domain("d1", "sys1", "alice@x.com", Some("http://old"), None)
            .await
            .unwrap();

        // 1) Warm the cache with a positive hit — the precondition of the bug.
        let cached = db
            .get_system_domain_by_name("alice@x.com")
            .await
            .unwrap()
            .expect("seeded row");
        assert_eq!(cached.webhook_url.as_deref(), Some("http://old"));
        assert!(
            db.domain_cache.read().unwrap().contains_key("alice@x.com"),
            "fixture must seed the cache, otherwise this test proves nothing"
        );

        // 2) Update the webhook and deactivate.
        let updated = db
            .update_system_domain("d1", Some("http://new"), None, Some(false))
            .await
            .unwrap()
            .expect("row exists");
        assert_eq!(updated.webhook_url.as_deref(), Some("http://new"));
        assert!(!updated.is_active);

        // 3) The very next read must already reflect the write — no sleep, no
        //    TTL wait.
        let fresh = db
            .get_system_domain_by_name("alice@x.com")
            .await
            .unwrap()
            .expect("row still exists");
        assert_eq!(
            fresh.webhook_url.as_deref(),
            Some("http://new"),
            "stale cache: update_system_domain must invalidate the domain cache"
        );
        assert!(!fresh.is_active, "deactivation must be visible immediately");

        // 4) The cache still caches: the read above repopulated the positive
        //    entry (invalidation, not disabling — TTL semantics preserved).
        let cache = db.domain_cache.read().unwrap();
        assert_eq!(cache.len(), 1);
        let (_, rec) = cache.get("alice@x.com").expect("positive hit re-cached");
        assert_eq!(
            rec.as_ref().unwrap().webhook_url.as_deref(),
            Some("http://new")
        );
    }

    #[tokio::test]
    async fn whitelist_conflict_overwrites_direction() {
        // Recreate = overwrite: direction is one of (to/from/all) per
        // (system_id, domain_addr, value); a later create with a different
        // direction replaces the existing rule (last write wins). This is
        // what makes the to→from→all sequence (category-4 4.3a/4.3c/4.3d)
        // work — previously the frozen-direction behavior (AUDIT-1 P2-7)
        // made a second direction un-persistable.
        let db = temp_db();
        db.insert_whitelist("sys1", "a@x.com", "from", "v@y.com", "system", None, None)
            .await
            .unwrap();
        db.insert_whitelist("sys1", "a@x.com", "to", "v@y.com", "system", None, None)
            .await
            .unwrap();
        let rec = db
            .get_whitelist("sys1", "a@x.com", "v@y.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.direction, "to", "later create overwrites direction");
        // Single row, not two.
        let n: i64 = db
            .call(|conn| {
                Ok(conn.query_row(
                    "SELECT count(*) FROM whitelists WHERE system_id='sys1' AND domain_addr='a@x.com' AND value='v@y.com'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(n, 1, "one row per (system_id, domain_addr, value)");
    }

    #[tokio::test]
    async fn endpoint_status_update_targets_existing_keys() {
        // Regression: a broken json_set path (`$.\"dom\".status` containing a
        // literal backslash) matched no key and instead created a garbage
        // key — the original endpoint stayed "pending" forever, so
        // check_all_endpoints_completed never returned true and webhook
        // delivery was retried indefinitely (re-running interceptors,
        // re-creating boards, rotating member tokens).
        let db = temp_db();
        let endpoints = r#"{"orch@y.com":{"url":"http://a","status":"pending"},"ver@y.com":{"url":"http://b","status":"pending"}}"#;
        db.insert_email(
            "e1",
            "sys1",
            "outbound",
            "s@x.com",
            "r@y.com",
            "subj",
            "body",
            Some(endpoints),
            None,
            None,
            3,
        )
        .await
        .unwrap();

        assert!(
            !db.check_all_endpoints_completed("e1").await.unwrap(),
            "both pending → not all completed"
        );

        assert!(
            db.update_email_endpoint_status("e1", "orch@y.com", "success")
                .await
                .unwrap(),
            "known endpoint key must match"
        );
        assert!(
            !db.check_all_endpoints_completed("e1").await.unwrap(),
            "one endpoint still pending → not all completed"
        );

        assert!(db
            .update_email_endpoint_status("e1", "ver@y.com", "success")
            .await
            .unwrap());
        assert!(
            db.check_all_endpoints_completed("e1").await.unwrap(),
            "all endpoints success → completed"
        );

        // No garbage key: the endpoints column must contain exactly the two
        // original domains (the old bug created a `\"orch@y.com` key and left
        // the real ones pending).
        let rec = db.get_email("e1").await.unwrap().unwrap();
        let v: serde_json::Value = serde_json::from_str(rec.endpoints.as_deref().unwrap()).unwrap();
        let obj = v.as_object().expect("endpoints is a JSON object");
        assert_eq!(obj.len(), 2, "no garbage keys in endpoints JSON");
        assert!(obj.contains_key("orch@y.com"));
        assert!(obj.contains_key("ver@y.com"));
    }

    #[tokio::test]
    async fn endpoint_status_update_creates_key_from_null_endpoints() {
        // Regression: pull-mode (bridge) domains build NO endpoint key at
        // insert time, so `endpoints` is NULL. SQLite `json_set(NULL, ...)`
        // returns NULL — the success mark was lost,
        // check_all_endpoints_completed stayed false, and the scheduler
        // treated the successful delivery as a failure, retrying to
        // max_attempts and re-inserting a pending delivery on every pass
        // (the 3x delivery storm). COALESCE(endpoints, '{}') makes the
        // success mark land and the email complete on first delivery.
        let db = temp_db();
        db.insert_email(
            "e1",
            "sys1",
            "inbound",
            "ext@x.com",
            "agent@pull.test",
            "subj",
            "body",
            None,
            None,
            None,
            3,
        )
        .await
        .unwrap();

        assert!(
            !db.check_all_endpoints_completed("e1").await.unwrap(),
            "NULL endpoints → not completed (nothing delivered yet)"
        );

        assert!(
            db.update_email_endpoint_status("e1", "pull.test", "success")
                .await
                .unwrap(),
            "NULL endpoints must gain the key, not stay NULL"
        );
        assert!(
            db.check_all_endpoints_completed("e1").await.unwrap(),
            "success mark must make the email complete"
        );

        // The key landed with the right status and nothing else.
        let rec = db.get_email("e1").await.unwrap().unwrap();
        let v: serde_json::Value = serde_json::from_str(rec.endpoints.as_deref().unwrap()).unwrap();
        let obj = v.as_object().expect("endpoints is a JSON object");
        assert_eq!(obj.len(), 1);
        assert_eq!(
            obj["pull.test"]["status"].as_str(),
            Some("success"),
            "status written under the domain key"
        );
    }

    // ── readying → ready → sending state machine ────────────────────
    //
    // The flake this guards: a tick batch used to see a freshly-inserted
    // inbound email (born `ready`) before its attachments were saved, and
    // delivered a payload with an empty attachment list. Now every email is
    // born `readying` and the tick only ever reads `ready`, so the race is
    // structurally impossible. These tests pin each invariant down.

    /// Activation-confirmation rows (the Cc copies that make reply-activation
    /// work) are retained in `emails` past the normal NDR window and removed
    /// only once the activation code itself expires — the cleanup batch reads
    /// `x-aimail-activation-expires-at` in preference to `last_sent_at`.
    #[tokio::test]
    async fn delivered_expired_prefers_activation_expiry_header() {
        let db = temp_db();
        let confirm = |expires: &str| {
            serde_json::json!({
                "x-aimail-activation-confirm": "1",
                "x-aimail-activation-expires-at": expires,
            })
            .to_string()
        };
        let future = confirm("2099-01-01T00:00:00.000Z");
        let past = confirm("2000-01-01T00:00:00.000Z");
        db.insert_email(
            "exp-plain",
            "sys1",
            "inbound",
            "a@x.com",
            "{}",
            "s",
            "b",
            None,
            None,
            None,
            3,
        )
        .await
        .unwrap();
        db.insert_email(
            "exp-live",
            "sys1",
            "inbound",
            "no-reply@x.com",
            "{}",
            "s",
            "b",
            None,
            None,
            Some(&future),
            3,
        )
        .await
        .unwrap();
        db.insert_email(
            "exp-stale",
            "sys1",
            "inbound",
            "no-reply@x.com",
            "{}",
            "s",
            "b",
            None,
            None,
            Some(&past),
            3,
        )
        .await
        .unwrap();
        for id in ["exp-plain", "exp-live", "exp-stale"] {
            db.update_email_delivered(id).await.unwrap();
        }

        // A cutoff one hour ahead expires the plain row (last_sent_at ≈ now)
        // and the already-expired confirmation — but never the live one.
        let cutoff = (chrono::Utc::now() + chrono::Duration::hours(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let expired: Vec<String> = db
            .get_delivered_expired_before(&cutoff, 50)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert!(expired.contains(&"exp-plain".to_string()), "{expired:?}");
        assert!(expired.contains(&"exp-stale".to_string()), "{expired:?}");
        assert!(
            !expired.contains(&"exp-live".to_string()),
            "a live activation confirmation must survive the NDR window: {expired:?}"
        );

        // Once the code expires, the same row is collected too.
        let after = (chrono::Utc::now() + chrono::Duration::days(365 * 200))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let later: Vec<String> = db
            .get_delivered_expired_before(&after, 50)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert!(later.contains(&"exp-live".to_string()), "{later:?}");
    }

    #[tokio::test]
    async fn born_state_is_readying() {
        // Invariant 1: every insert lands in `readying`, never `ready`.
        let db = temp_db();
        db.insert_email(
            "born1", "sys1", "inbound", "a@x.com", "{}", "s", "b", None, None, None, 3,
        )
        .await
        .unwrap();
        let rec = db.get_email("born1").await.unwrap().unwrap();
        assert_eq!(rec.status, "readying");
    }

    #[tokio::test]
    async fn readying_invisible_to_tick_and_overlimit() {
        // Invariant 2 (the flake fix): the tick (Flow 2) and the overlimit
        // fetch (Flow 1) only read `ready`. A born `readying` email is
        // invisible to both, so a half-prepared payload can never be
        // delivered early. Once flipped to `ready`, the tick sees it.
        let db = temp_db();
        db.insert_email(
            "inv1", "sys1", "inbound", "a@x.com", "{}", "s", "b", None, None, None, 3,
        )
        .await
        .unwrap();
        assert!(
            db.get_pending_retry_emails(10).await.unwrap().is_empty(),
            "tick must not see a readying email"
        );
        assert!(
            db.get_overlimit_emails(10).await.unwrap().is_empty(),
            "overlimit fetch must not see a readying email"
        );

        // Flip to ready (what crash recovery / retry fallback do) → visible.
        assert!(db.flip_readying_to_ready("inv1").await.unwrap());
        assert_eq!(db.get_pending_retry_emails(10).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn claim_ready_accepts_readying_and_ready() {
        // Invariant 3: the trigger claims from either state via CAS.
        // `readying` (first delivery) and `ready` (recovery / retry
        // fallback) are both claimable; a second claim must fail
        // (single-delivery guarantee).
        let db = temp_db();
        db.insert_email(
            "c1", "sys1", "inbound", "a@x.com", "{}", "s", "b", None, None, None, 3,
        )
        .await
        .unwrap();
        let first = db.claim_ready("c1").await.unwrap();
        assert!(first.is_some(), "trigger must claim a readying email");
        assert_eq!(first.unwrap().status, "sending");
        assert!(
            db.claim_ready("c1").await.unwrap().is_none(),
            "double claim must fail — single delivery"
        );

        // A `ready` email (retry fallback) is claimable too; `sending` is not.
        db.insert_email(
            "c2", "sys1", "inbound", "a@x.com", "{}", "s", "b", None, None, None, 3,
        )
        .await
        .unwrap();
        db.flip_readying_to_ready("c2").await.unwrap();
        assert!(db.claim_ready("c2").await.unwrap().is_some());
        assert!(db.claim_ready("c2").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn flip_readying_is_cas() {
        // Invariant 4: the crash-recovery flip is a no-op once a trigger has
        // already claimed the email (flip-vs-claim race resolves safely).
        let db = temp_db();
        db.insert_email(
            "f1", "sys1", "inbound", "a@x.com", "{}", "s", "b", None, None, None, 3,
        )
        .await
        .unwrap();
        assert!(db.claim_ready("f1").await.unwrap().is_some());
        assert!(
            !db.flip_readying_to_ready("f1").await.unwrap(),
            "flip must not resurrect a claimed email"
        );
    }

    #[tokio::test]
    async fn ready_retry_relands_in_ready_not_readying() {
        // Invariant 5: a failed delivery falls back to `ready` (with a
        // backoff), never back to `readying` — so a retry is always
        // tick-claimable and can never re-enter the hidden birth state.
        let db = temp_db();
        db.insert_email(
            "r1", "sys1", "inbound", "a@x.com", "{}", "s", "b", None, None, None, 3,
        )
        .await
        .unwrap();
        db.claim_ready("r1").await.unwrap(); // trigger → sending
        let rec = db
            .update_email_ready_retry("r1", 1, "2099-01-01T00:00:00Z")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.status, "ready");
        // Past-due retry is visible to the tick.
        db.update_email_ready_retry("r1", 1, "2000-01-01T00:00:00Z")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(db.get_pending_retry_emails(10).await.unwrap().len(), 1);
    }

    // ── Two-key bootstrap (2026-09-26 owner ruling) ─────────────────────────────
    // A = gateway-side platform-category admin key, B = agent-side system key. Both share
    // the instance's bootstrap `system_id`, and `api_keys` carries a UNIQUE index on
    // (system_id, domain_addr), so B is stored under the reserved `.system` scope marker.
    #[tokio::test]
    async fn gateway_and_agent_keys_coexist_for_one_system() {
        let db = temp_db();
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            "system-1",
            "",
            "hashA",
            "prefA",
            &["platform".to_string(), "system".to_string()],
            None,
            "platform",
        ))
        .await
        .unwrap();
        // B under the reserved marker — must NOT collide with A's empty domain_addr.
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            "system-1",
            crate::core::server::SYSTEM_KEY_DOMAIN_ADDR,
            "hashB",
            "prefB",
            &["system".to_string()],
            None,
            "system",
        ))
        .await
        .expect("system key must coexist with the platform key of the same system");

        let all = db.list_api_keys().await.unwrap();
        assert_eq!(all.len(), 2, "both bootstrap keys live in one DB");
        assert_eq!(all.iter().filter(|k| k.category == "platform").count(), 1);
        assert_eq!(all.iter().filter(|k| k.category == "system").count(), 1);
        // Identity lookup matches either column: the shared system id resolves BOTH keys,
        // the reserved marker resolves the agent-side one.
        assert_eq!(
            db.list_api_keys_by_identity("system-1")
                .await
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            db.list_api_keys_by_identity(crate::core::server::SYSTEM_KEY_DOMAIN_ADDR)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    // Legacy single-system instances provisioned the admin key as category="system"
    // (empty domain_addr). Aligning it must be an in-place UPDATE — re-minting would
    // rotate the deployment root secret and strand every sealed credential.
    #[tokio::test]
    async fn legacy_system_admin_key_is_aligned_in_place() {
        let db = temp_db();
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            "system-1",
            "",
            "hashLegacy",
            "prefLegacy",
            &["system".to_string()],
            None,
            "system",
        ))
        .await
        .unwrap();
        let factory = crate::core::factory::EnvFactory::new(
            std::sync::Arc::new(db.clone()),
            std::sync::Arc::new(crate::base::strategy::BaseSystemStore),
        );

        let migrated = crate::core::server::align_legacy_system_admin_key(&factory, "system-1")
            .await
            .unwrap()
            .expect("legacy row is found");
        assert_eq!(migrated.category, "system");
        assert_eq!(migrated.key_hash, "hashLegacy");

        let platform_rows = db
            .list_api_keys_by_system("system-1", "platform")
            .await
            .unwrap();
        assert_eq!(
            platform_rows.len(),
            1,
            "row now carries the platform category"
        );
        assert_eq!(
            platform_rows[0].key_hash, "hashLegacy",
            "raw key material untouched"
        );
        assert_eq!(
            platform_rows[0].scopes,
            vec!["platform".to_string(), "system".to_string()]
        );
        assert!(
            db.list_api_keys_by_system("system-1", "system")
                .await
                .unwrap()
                .is_empty(),
            "no system-category admin key remains (only the migration target)"
        );

        // Idempotent: a second pass finds nothing left to align.
        assert!(
            crate::core::server::align_legacy_system_admin_key(&factory, "system-1")
                .await
                .unwrap()
                .is_none()
        );
    }

    // ── D11: identity lookup uses per-column indexes, not a full scan ─────
    #[tokio::test]
    async fn d11_identity_lookup_searches_via_indexes_not_full_scan() {
        let (db, path) = temp_db_with_path();
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            "system-1",
            "agent@shared.example",
            "hashA",
            "prefA",
            &["agent".to_string()],
            None,
            "agent",
        ))
        .await
        .unwrap();
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            "system-1",
            "",
            "hashB",
            "prefB",
            &["system".to_string()],
            None,
            "system",
        ))
        .await
        .unwrap();

        // Behavior: an address-scoped identity resolves the address key, the
        // system identity resolves the system key.
        assert_eq!(
            db.list_api_keys_by_identity("agent@shared.example")
                .await
                .unwrap()
                .len(),
            1
        );
        let by_system = db.list_api_keys_by_identity("system-1").await.unwrap();
        assert_eq!(
            by_system.len(),
            2,
            "both keys match the shared system identity"
        );

        // Plan: the split query must SEARCH both halves via the per-column
        // indexes — no SCAN of api_keys anywhere.
        let raw = rusqlite::Connection::open(&path).unwrap();
        let plan: Vec<String> = {
            let mut stmt = raw
                .prepare(
                    "EXPLAIN QUERY PLAN
                     SELECT id FROM api_keys WHERE is_active = 1 AND (expires_at IS NULL OR expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) AND domain_addr = 'x'
                     UNION ALL
                     SELECT id FROM api_keys WHERE is_active = 1 AND (expires_at IS NULL OR expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) AND system_id = 'x'",
                )
                .unwrap();
            let rows = stmt.query_map([], |r| r.get::<_, String>(3)).unwrap();
            let mut out = Vec::new();
            for row in rows {
                out.push(row.unwrap());
            }
            out
        };
        let joined = plan.join("\n");
        assert!(
            !joined.to_uppercase().contains("SCAN API_KEYS"),
            "D11: auth identity query must not full-scan api_keys: {joined}"
        );
        assert!(
            joined.to_uppercase().contains("USING INDEX"),
            "D11: both halves must SEARCH via an index: {joined}"
        );
    }

    // ── D10: manager_address normalized on write, legacy rows migrated ─────
    #[tokio::test]
    async fn d10_manager_address_normalized_lowercased_on_write() {
        let db = temp_db();
        let rec = db
            .upsert_domain_addr_meta(
                "Agent@Shared.Example",
                "system-1",
                Some("  Manager@Example.COM "),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            rec.manager_address, "manager@example.com",
            "write side must trim + lowercase manager_address"
        );
        let again = db
            .get_domain_addr_meta("agent@shared.example")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again.manager_address, "manager@example.com");
    }

    #[tokio::test]
    async fn d10_legacy_mixed_case_manager_is_migrated_on_open() {
        let (db, path) = temp_db_with_path();
        // Simulate a pre-D10 row (mixed case) by bypassing the D10 write-side
        // normalization with a raw INSERT, then reopen the DB (fresh process)
        // and assert run_migrations lowercased it.
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute(
                "INSERT INTO domain_addr_meta (email_address, system_id, manager_address, agent_signature, agent_persona, is_active, created_at, updated_at)
                 VALUES ('legacy@test.com', 'system-1', 'Legacy@Test.COM', '', '', 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                [],
            )
            .unwrap();
        }
        drop(db);
        let db2 = Database::open(&path, 4, None).unwrap();
        let rec = db2
            .get_domain_addr_meta("legacy@test.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            rec.manager_address, "legacy@test.com",
            "one-time migration must lowercase the legacy row"
        );
    }

    // ── D5: batched last_used_at flush ──

    #[tokio::test]
    async fn d5_batched_last_used_one_write_per_key_per_flush() {
        let dir = std::env::temp_dir().join(format!("aimailgw-d5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = std::sync::Arc::new(Database::open(dir.join("aimail.db"), 4, None).unwrap());

        let rec = db
            .insert_api_key(crate::core::storage::ApiKeyParams::new(
                "sys1",
                "agent@test.com",
                &"a".repeat(64),
                "abcd",
                &["agent".to_string()],
                None,
                "agent",
            ))
            .await
            .unwrap();

        let tracker = std::sync::Arc::new(crate::core::factory::LastUsedTracker::new());
        // 100 uses of the same key within one second — the hot path only
        // notes in memory (zero DB writes here).
        for _ in 0..100 {
            tracker.note(rec.id);
        }
        // One flush → exactly one pending id → one UPDATE (≤ 2 by contract).
        let written = crate::core::server::last_used_flush_once(&db, &tracker)
            .await
            .unwrap_or_else(|e| panic!("flush: {e}"));
        assert_eq!(written, 1);
        // The second flush right after has nothing to write.
        let written2 = crate::core::server::last_used_flush_once(&db, &tracker)
            .await
            .unwrap_or_else(|e| panic!("flush: {e}"));
        assert_eq!(written2, 0);

        // The value landed in the database.
        let rec_id = rec.id;
        let v: Option<String> = db
            .call(move |conn| {
                let mut stmt = conn.prepare("SELECT last_used_at FROM api_keys WHERE id = ?1")?;
                let mut rows = stmt.query_map([rec_id], |r| r.get::<_, String>(0))?;
                match rows.next() {
                    Some(Ok(v)) => Ok(Some(v)),
                    Some(Err(e)) => Err(e.into()),
                    None => Ok(None),
                }
            })
            .await
            .unwrap();
        assert!(
            v.as_deref().unwrap().starts_with('2'),
            "last_used_at: {v:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn aimail_client_pending_is_isolated_and_ackable() {
        let db = temp_db();
        db.commit_address_workspace_binding(
            "asid_a",
            "a@x.test",
            "sys_a",
            "host_a",
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        db.commit_address_workspace_binding(
            "asid_b",
            "b@x.test",
            "sys_b",
            "host_b",
            &"b".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        let a = db
            .insert_pending_delivery("sys_a", "a@x.test", "a@x.test", "{}", "{}")
            .await
            .unwrap();
        let b = db
            .insert_pending_delivery("sys_b", "b@x.test", "b@x.test", "{}", "{}")
            .await
            .unwrap();

        let only_a = db
            .list_pending_for_aimail_client("asid_a", 50)
            .await
            .unwrap();
        assert_eq!(only_a.iter().map(|r| r.id).collect::<Vec<_>>(), vec![a]);
        let only_b = db
            .list_pending_for_aimail_client("asid_b", 50)
            .await
            .unwrap();
        assert_eq!(only_b.iter().map(|r| r.id).collect::<Vec<_>>(), vec![b]);

        // Cross-owner ack must affect 0 rows.
        assert_eq!(
            db.ack_pending_for_aimail_client("asid_a", &[b])
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            db.ack_pending_for_aimail_client("asid_a", &[a])
                .await
                .unwrap(),
            1
        );
        assert!(db
            .list_pending_for_aimail_client("asid_b", 50)
            .await
            .unwrap()
            .iter()
            .any(|r| r.id == b));
    }

    #[tokio::test]
    async fn aimail_client_ownership_is_removed_only_after_last_agent_key() {
        let db = temp_db();
        db.bind_aimail_client_address("asid_x", "x@x.test", "sys_x", "host_x")
            .await
            .unwrap();
        let key = db
            .insert_api_key(ApiKeyParams::new(
                "sys_x",
                "x@x.test",
                "hash_x",
                "prefix",
                &["agent".to_string()],
                None,
                "agent",
            ))
            .await
            .unwrap();
        // A live agent key still owns the address: keep the mapping.
        assert!(!db
            .remove_aimail_client_address_if_unowned("sys_x", "x@x.test")
            .await
            .unwrap());
        assert_eq!(
            db.list_aimail_client_addresses("asid_x")
                .await
                .unwrap()
                .len(),
            1
        );
        // Last key removed ⇒ ownership row is deleted.
        db.delete_api_key(key.id).await.unwrap();
        assert!(db
            .remove_aimail_client_address_if_unowned("sys_x", "x@x.test")
            .await
            .unwrap());
        assert!(db
            .list_aimail_client_addresses("asid_x")
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn aimail_client_pending_is_isolated_across_gateway_databases() {
        // Two Gateways are independent databases; the same AimailClientId and
        // address must not leak pending rows across them.
        let a = temp_db();
        let b = temp_db();
        a.commit_address_workspace_binding(
            "asid_same",
            "same@x.test",
            "sys_a",
            "host_same",
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        b.commit_address_workspace_binding(
            "asid_same",
            "same@x.test",
            "sys_b",
            "host_same",
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        let id_a = a
            .insert_pending_delivery("sys_a", "same@x.test", "same@x.test", "{}", "{}")
            .await
            .unwrap();
        let id_b = b
            .insert_pending_delivery("sys_b", "same@x.test", "same@x.test", "{}", "{}")
            .await
            .unwrap();

        assert_eq!(
            a.list_pending_for_aimail_client("asid_same", 50)
                .await
                .unwrap()
                .iter()
                .map(|r| r.id)
                .collect::<Vec<_>>(),
            vec![id_a]
        );
        assert_eq!(
            b.list_pending_for_aimail_client("asid_same", 50)
                .await
                .unwrap()
                .iter()
                .map(|r| r.id)
                .collect::<Vec<_>>(),
            vec![id_b]
        );
        // Ack ids are local to each Gateway's database; acking A's row must
        // not clear B's row.
        assert_eq!(
            a.ack_pending_for_aimail_client("asid_same", &[id_a])
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            b.list_pending_for_aimail_client("asid_same", 50)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn d5_tracker_note_is_idempotent_and_drain_clears() {
        use crate::core::factory::LastUsedTracker;
        let t = LastUsedTracker::new();
        for _ in 0..50 {
            t.note(7);
        }
        t.note(8);
        let v = t.drain();
        assert_eq!(v.len(), 2, "50 notes of one key collapse to one entry");
        assert!(v.contains(&7) && v.contains(&8));
        assert!(t.drain().is_empty(), "drain clears the set");
    }
    #[tokio::test]
    async fn config_domain_seed_is_insert_only() {
        let db = temp_db();
        assert!(db
            .seed_system_domain_if_absent("cfg-a.example", "sys", "a.example", None, None)
            .await
            .unwrap());
        // Second seed must not overwrite the existing row.
        assert!(!db
            .seed_system_domain_if_absent(
                "cfg-a.example",
                "sys",
                "a.example",
                Some("http://127.0.0.1/hook"),
                None,
            )
            .await
            .unwrap());
        let rec = db
            .get_system_domain_by_name("a.example")
            .await
            .unwrap()
            .expect("seeded row");
        assert_eq!(rec.webhook_url, None, "existing row must be untouched");
    }

    #[tokio::test]
    async fn applicants_upsert_is_immutable_and_normalizes_email() {
        let db = temp_db();
        assert!(db
            .upsert_applicant("Ada@Example.COM", "Ada")
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            db.upsert_applicant("ada@example.com", "Other")
                .await
                .unwrap()
                .as_deref(),
            Some("Ada"),
            "the first verified name must be returned and never overwritten"
        );
    }
}

#[cfg(test)]
mod workspace_binding_tests {
    use super::*;

    /// Unique scratch path under the OS temp dir (no dev-dependency needed).
    fn temp_db() -> Database {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("aimail-gw-wb-{}-{}", std::process::id(), n));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let db = Database::open(dir.join("test.db"), 1, None).expect("open db");
        let _ = dir; // kept for the process lifetime
        db
    }

    const HOST_A: &str = "did:key:z6MkhQ9TneXAmiZkCMegvp2ZNxAzbhnLFCjpTqCrvXxYRmJf";
    const HOST_B: &str = "did:key:z6MkumqyBa3RYB7Uc4RNbEJMkTvW79APEQwuEXangEoYuEHN";
    const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn in_days(days: i64) -> String {
        (chrono::Utc::now() + chrono::Duration::days(days))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    }

    #[tokio::test]
    async fn fresh_db_has_workspace_binding_tables_and_no_address_anchor() {
        let db = temp_db();
        db.call(|conn| {
            let names: Vec<String> = conn
                .prepare("SELECT name FROM sqlite_master WHERE type='table'")?
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<_, _>>()?;
            assert!(!names.contains(&"address_anchor".to_string()));
            assert!(names.contains(&"address_workspace_binding".to_string()));
            assert!(names.contains(&"address_host_bindings".to_string()));
            assert!(names.contains(&"manager_transfers".to_string()));
            assert!(names.contains(&"manager_recoveries".to_string()));
            let host_column: i64 = conn.query_row(
                "SELECT COUNT(*) FROM pragma_table_info('aimail_client_addresses') WHERE name='host_id'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(host_column, 1);
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn workspace_binding_state_machine_creates_renews_conflicts_releases_and_remaps() {
        let db = temp_db();
        let email = "a@example.com";
        let (record, transition, previous) = db
            .commit_address_workspace_binding(
                "zclient", email, "sys1", HOST_A, DIGEST_A, None, true,
            )
            .await
            .unwrap();
        assert_eq!(transition, WorkspaceBindingTransition::Created);
        assert_eq!(record.mapping_version, 1);
        assert_eq!(record.state, "active");
        assert_eq!(record.welcome_state, "pending");
        assert_eq!(previous, None);
        assert_eq!(
            db.aimail_client_membership_host("zclient", email, "sys1")
                .await
                .unwrap()
                .as_deref(),
            Some(HOST_A)
        );
        let witness = db
            .aimail_client_address_witnesses_cached("zclient")
            .await
            .unwrap();
        assert_eq!(witness.len(), 1);
        assert!(witness[0].is_active_at(chrono::Utc::now()));

        // Same holder + digest: active renewal, mapping_version and welcome unchanged.
        let (record, transition, previous) = db
            .commit_address_workspace_binding(
                "zclient", email, "sys1", HOST_A, DIGEST_A, None, true,
            )
            .await
            .unwrap();
        assert_eq!(transition, WorkspaceBindingTransition::Renewed);
        assert_eq!(record.mapping_version, 1);
        assert_eq!(record.welcome_state, "pending");
        assert_eq!(previous.as_deref(), Some("zclient"));

        // Active with a different digest: conflict, no state change.
        let err = db
            .commit_address_workspace_binding(
                "zclient", email, "sys1", HOST_A, DIGEST_B, None, false,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Conflict(ref m) if m == "workspace_binding_conflict"));
        let unchanged = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unchanged.workspace_binding, DIGEST_A);
        assert_eq!(unchanged.state, "active");

        // Active with a different HostID: conflict too.
        let err = db
            .commit_address_workspace_binding(
                "zother", email, "sys1", HOST_B, DIGEST_A, None, false,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Conflict(_)));

        // Owner release (matching holder + digest) -> unbound + pending welcome cancelled.
        let released = db
            .release_address_workspace_binding("zclient", email, HOST_A, DIGEST_A)
            .await
            .unwrap();
        match released {
            WorkspaceBindingRelease::Released {
                mapping_version,
                welcome_state,
            } => {
                assert_eq!(mapping_version, 1);
                assert_eq!(welcome_state, "cancelled");
            }
            other => panic!("expected released, got {other:?}"),
        }
        let witness = db
            .aimail_client_address_witnesses_cached("zclient")
            .await
            .unwrap();
        assert!(!witness[0].is_active_at(chrono::Utc::now()));

        // Idempotent release while already unbound.
        match db
            .release_address_workspace_binding("zclient", email, HOST_A, DIGEST_A)
            .await
            .unwrap()
        {
            WorkspaceBindingRelease::AlreadyUnbound { mapping_version } => {
                assert_eq!(mapping_version, Some(1))
            }
            other => panic!("expected already_unbound, got {other:?}"),
        }

        // Unbound + same digest: restore with the same mapping_version; welcome stays cancelled.
        let (record, transition, _) = db
            .commit_address_workspace_binding(
                "zclient", email, "sys1", HOST_A, DIGEST_A, None, true,
            )
            .await
            .unwrap();
        assert_eq!(transition, WorkspaceBindingTransition::Restored);
        assert_eq!(record.mapping_version, 1);
        assert_eq!(record.welcome_state, "cancelled");

        // Release then remap to a different digest/HostID -> mapping_version increments.
        db.release_address_workspace_binding("zclient", email, HOST_A, DIGEST_A)
            .await
            .unwrap();
        let (record, transition, _) = db
            .commit_address_workspace_binding(
                "zclient", email, "sys1", HOST_B, DIGEST_B, None, true,
            )
            .await
            .unwrap();
        assert_eq!(transition, WorkspaceBindingTransition::Remapped);
        assert_eq!(record.mapping_version, 2);
        assert_eq!(record.holder_host_id, HOST_B);
        assert_eq!(record.welcome_state, "cancelled");

        // Release of an email with no binding row is an idempotent no-row success.
        match db
            .release_address_workspace_binding("zclient", "none@example.com", HOST_A, DIGEST_A)
            .await
            .unwrap()
        {
            WorkspaceBindingRelease::AlreadyUnbound { mapping_version } => {
                assert_eq!(mapping_version, None)
            }
            other => panic!("expected already_unbound, got {other:?}"),
        }
    }

    async fn seed_workspace_binding(db: &Database, email: &str) {
        db.commit_address_workspace_binding(
            "zclient", email, "sys1", HOST_A, DIGEST_A, None, false,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn address_host_bindings_follow_workspace_release_and_never_revive() {
        let db = temp_db();
        let email = "host-binding@example.com";
        seed_workspace_binding(&db, email).await;
        let hash1 = format!("blake2b:{}", "1".repeat(64));
        let first = db
            .commit_address_host_binding(&hash1, email, HOST_A, "did:key:test", "{}", None)
            .await
            .unwrap();
        assert_eq!(first.state, "active");

        let hash2 = format!("blake2b:{}", "2".repeat(64));
        db.commit_address_host_binding(&hash2, email, HOST_A, "did:key:test", "{}", None)
            .await
            .unwrap();
        assert_eq!(
            db.get_address_host_binding(&hash1)
                .await
                .unwrap()
                .unwrap()
                .state,
            "revoked"
        );
        assert_eq!(
            db.get_address_host_binding(&hash2)
                .await
                .unwrap()
                .unwrap()
                .state,
            "active"
        );

        db.release_address_workspace_binding("zclient", email, HOST_A, DIGEST_A)
            .await
            .unwrap();
        assert_eq!(
            db.get_address_host_binding(&hash2)
                .await
                .unwrap()
                .unwrap()
                .state,
            "revoked"
        );

        seed_workspace_binding(&db, email).await;
        let error = db
            .commit_address_host_binding(&hash2, email, HOST_A, "did:key:test", "{}", None)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            AppError::Conflict(ref code) if code == "address_host_binding_revoked"
        ));
        let hash3 = format!("blake2b:{}", "3".repeat(64));
        let third = db
            .commit_address_host_binding(&hash3, email, HOST_A, "did:key:test", "{}", None)
            .await
            .unwrap();
        assert_eq!(third.state, "active");
    }

    #[tokio::test]
    async fn workspace_validity_change_revokes_address_host_bindings() {
        let db = temp_db();
        let email = "host-binding-validity@example.com";
        seed_workspace_binding(&db, email).await;
        let hash = format!("blake2b:{}", "4".repeat(64));
        db.commit_address_host_binding(&hash, email, HOST_A, "did:key:test", "{}", None)
            .await
            .unwrap();
        let valid_until = in_days(1);
        let (_, transition, _) = db
            .commit_address_workspace_binding(
                "zclient",
                email,
                "sys1",
                HOST_A,
                DIGEST_A,
                Some(&valid_until),
                false,
            )
            .await
            .unwrap();
        assert_eq!(transition, WorkspaceBindingTransition::Renewed);
        assert_eq!(
            db.get_address_host_binding(&hash)
                .await
                .unwrap()
                .unwrap()
                .state,
            "revoked"
        );
    }

    #[tokio::test]
    async fn address_host_binding_commit_rejects_validity_not_matching_workspace() {
        let db = temp_db();
        let email = "host-binding-stale@example.com";
        seed_workspace_binding(&db, email).await;
        let hash = format!("blake2b:{}", "5".repeat(64));
        let error = db
            .commit_address_host_binding(&hash, email, HOST_A, "did:key:test", "{}", Some(1))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            AppError::Conflict(ref code) if code == "address_host_binding_stale"
        ));
        assert!(db.get_address_host_binding(&hash).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn address_host_binding_admin_revoke_is_idempotent_and_keeps_workspace_binding() {
        let db = temp_db();
        let email = "host-binding-admin@example.com";
        seed_workspace_binding(&db, email).await;
        let hash = format!("blake2b:{}", "6".repeat(64));
        db.commit_address_host_binding(&hash, email, HOST_A, "did:key:test", "{}", None)
            .await
            .unwrap();
        let first = db.revoke_address_host_binding(&hash).await.unwrap();
        assert_eq!(first.state, "revoked");
        assert!(first.revoked_at.is_some());
        let revoked_at = first.revoked_at.clone();
        let second = db.revoke_address_host_binding(&hash).await.unwrap();
        assert_eq!(second.state, "revoked");
        assert_eq!(second.revoked_at, revoked_at);
        assert!(db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap()
            .is_active_at(chrono::Utc::now()));
        let error = db
            .revoke_address_host_binding(&format!("blake2b:{}", "7".repeat(64)))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            AppError::NotFound(ref code) if code == "address_host_binding_not_found"
        ));
    }

    #[tokio::test]
    async fn welcome_state_is_first_activation_only_and_worker_transitions_are_idempotent() {
        let db = temp_db();
        // eligibility false → none
        let (rec, _, _) = db
            .commit_address_workspace_binding(
                "z1",
                "none@example.com",
                "sys1",
                HOST_A,
                DIGEST_A,
                None,
                false,
            )
            .await
            .unwrap();
        assert_eq!(rec.welcome_state, "none");

        // eligibility true → pending, one claim at a time, stable welcome_at across retry.
        let (rec, _, _) = db
            .commit_address_workspace_binding(
                "z1",
                "pending@example.com",
                "sys1",
                HOST_A,
                DIGEST_A,
                None,
                true,
            )
            .await
            .unwrap();
        assert_eq!(rec.welcome_state, "pending");
        assert!(
            !rec.welcome_ready,
            "automatic welcome waits for the first pull"
        );
        assert_eq!(
            db.list_pending_welcome_bindings(10).await.unwrap().len(),
            0,
            "a pending welcome is not worker-visible before the first claim-bearing pull"
        );
        assert!(
            db.claim_pending_welcome("pending@example.com")
                .await
                .unwrap()
                .is_none(),
            "claim must refuse an unready welcome"
        );
        assert_eq!(
            db.mark_welcome_ready(&["pending@example.com".to_string()])
                .await
                .unwrap(),
            1
        );
        let pending = db.list_pending_welcome_bindings(10).await.unwrap();
        assert_eq!(
            pending
                .iter()
                .map(|r| r.email_address.as_str())
                .collect::<Vec<_>>(),
            vec!["pending@example.com"]
        );
        let claimed = db
            .claim_pending_welcome("pending@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claimed.welcome_state, "sending");
        let first_at = claimed.welcome_at.clone();
        assert!(first_at.is_some());
        assert!(db
            .claim_pending_welcome("pending@example.com")
            .await
            .unwrap()
            .is_none());
        db.finish_welcome_delivery("pending@example.com", false)
            .await
            .unwrap();
        let claimed_again = db
            .claim_pending_welcome("pending@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            claimed_again.welcome_at, first_at,
            "welcome_at must be fixed on first claim"
        );
        db.finish_welcome_delivery("pending@example.com", true)
            .await
            .unwrap();
        let sent = db
            .get_address_workspace_binding("pending@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sent.welcome_state, "sent");

        // A same-mapping renewal must not re-arm welcome.
        let (renewed, transition, _) = db
            .commit_address_workspace_binding(
                "z1",
                "pending@example.com",
                "sys1",
                HOST_A,
                DIGEST_A,
                None,
                true,
            )
            .await
            .unwrap();
        assert_eq!(transition, WorkspaceBindingTransition::Renewed);
        assert_eq!(renewed.welcome_state, "sent");

        // Releasing an address with a pending welcome cancels it.
        db.commit_address_workspace_binding(
            "z1",
            "cancel@example.com",
            "sys1",
            HOST_A,
            DIGEST_A,
            None,
            true,
        )
        .await
        .unwrap();
        db.release_address_workspace_binding("z1", "cancel@example.com", HOST_A, DIGEST_A)
            .await
            .unwrap();
        let cancelled = db
            .get_address_workspace_binding("cancel@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cancelled.welcome_state, "cancelled");
    }

    #[tokio::test]
    async fn welcome_sending_lease_is_reclaimed_and_release_cancels_sending() {
        let db = temp_db();
        let email = "lease@example.com";
        db.commit_address_workspace_binding("z1", email, "sys1", HOST_A, DIGEST_A, None, true)
            .await
            .unwrap();
        db.mark_welcome_ready(&[email.to_string()]).await.unwrap();
        let claimed = db
            .claim_pending_welcome(email)
            .await
            .unwrap()
            .expect("ready welcome claim");
        let first_at = claimed.welcome_at.clone();
        assert_eq!(claimed.welcome_state, "sending");
        assert!(claimed.welcome_lease_until.is_some());
        assert_eq!(
            db.reclaim_stale_welcome_leases().await.unwrap(),
            0,
            "a live lease must not be reclaimed"
        );

        // Simulate a crash leaving the row `sending` with an expired lease.
        let email_owned = email.to_string();
        db.call(move |conn| {
            conn.execute(
                "UPDATE address_workspace_binding SET welcome_lease_until = ?2 WHERE email_address = ?1",
                params![email_owned, "2000-01-01T00:00:00.000Z"],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(db.reclaim_stale_welcome_leases().await.unwrap(), 1);
        let reclaimed = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reclaimed.welcome_state, "pending");
        assert_eq!(
            reclaimed.welcome_at, first_at,
            "reclaim must preserve the first-claim timestamp"
        );
        assert!(reclaimed.welcome_lease_until.is_none());
        assert!(reclaimed.welcome_ready);
        let claimed_again = db
            .claim_pending_welcome(email)
            .await
            .unwrap()
            .expect("reclaimed welcome can be claimed again");
        assert_eq!(claimed_again.welcome_at, first_at);

        // Release while `sending` must cancel (not leave a stuck sending row).
        db.release_address_workspace_binding("z1", email, HOST_A, DIGEST_A)
            .await
            .unwrap();
        let released = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(released.state, "unbound");
        assert_eq!(released.welcome_state, "cancelled");
        assert!(released.welcome_lease_until.is_none());
        // A late worker completion cannot resurrect the cancelled welcome.
        db.finish_welcome_delivery(email, true).await.unwrap();
        let after_finish = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_finish.welcome_state, "cancelled");
        assert_eq!(db.reclaim_stale_welcome_leases().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn workspace_binding_expiry_and_host_mismatch_are_inactive() {
        let db = temp_db();
        let past = (chrono::Utc::now() - chrono::Duration::days(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        db.commit_address_workspace_binding(
            "z1",
            "expired@example.com",
            "sys1",
            HOST_A,
            DIGEST_A,
            Some(&past),
            false,
        )
        .await
        .unwrap();
        assert!(!db
            .is_workspace_binding_active("expired@example.com", chrono::Utc::now())
            .await
            .unwrap());
        let witness = db
            .aimail_client_address_witnesses_cached("z1")
            .await
            .unwrap();
        assert!(!witness[0].is_active_at(chrono::Utc::now()));

        let future = in_days(1);
        db.commit_address_workspace_binding(
            "z1",
            "expired@example.com",
            "sys1",
            HOST_A,
            DIGEST_A,
            Some(&future),
            false,
        )
        .await
        .unwrap();
        assert!(db
            .is_workspace_binding_active("expired@example.com", chrono::Utc::now())
            .await
            .unwrap());

        // The witness requires membership.host_id == holder_host_id.
        let mut tampered = db
            .aimail_client_address_witnesses_cached("z1")
            .await
            .unwrap()[0]
            .clone();
        tampered.host_id = HOST_B.to_string();
        assert!(!tampered.is_active_at(chrono::Utc::now()));
    }

    #[tokio::test]
    async fn stale_cache_miss_is_dropped_after_a_concurrent_invalidation() {
        let db = temp_db();
        db.commit_address_workspace_binding(
            "z1",
            "a@example.com",
            "sys1",
            HOST_A,
            DIGEST_A,
            None,
            false,
        )
        .await
        .unwrap();
        // A cache miss captures the generation before it reads the DB.
        let generation_before = db.workspace_binding_cache_generation.load(Ordering::SeqCst);
        // A writer releases the address and invalidates the key while the miss is
        // still "in flight".
        db.release_address_workspace_binding("z1", "a@example.com", HOST_A, DIGEST_A)
            .await
            .unwrap();
        let stale = Arc::new(vec![WorkspaceBindingWitness {
            address: "a@example.com".to_string(),
            host_id: HOST_A.to_string(),
            workspace_binding: Some(DIGEST_A.to_string()),
            binding_state: Some("active".to_string()),
            holder_host_id: Some(HOST_A.to_string()),
            valid_until: None,
        }]);
        db.workspace_binding_cache_store_if_generation("z1".to_string(), stale, generation_before);
        let cached = db
            .aimail_client_address_witnesses_cached("z1")
            .await
            .unwrap();
        assert_eq!(
            cached[0].binding_state.as_deref(),
            Some("unbound"),
            "a stale miss must not populate the cache after invalidation"
        );
    }

    #[tokio::test]
    async fn witness_cache_is_invalidated_by_release_and_rebind_and_rebind_preserves_host() {
        let db = temp_db();
        db.commit_address_workspace_binding(
            "zold",
            "a@example.com",
            "sys1",
            HOST_A,
            DIGEST_A,
            None,
            false,
        )
        .await
        .unwrap();
        let cached = db
            .aimail_client_address_witnesses_cached("zold")
            .await
            .unwrap();
        assert!(cached[0].is_active_at(chrono::Utc::now()));
        db.release_address_workspace_binding("zold", "a@example.com", HOST_A, DIGEST_A)
            .await
            .unwrap();
        let after_release = db
            .aimail_client_address_witnesses_cached("zold")
            .await
            .unwrap();
        assert_eq!(
            after_release[0].binding_state.as_deref(),
            Some("unbound"),
            "release must invalidate the hot-path cache"
        );

        db.commit_address_workspace_binding(
            "zold",
            "a@example.com",
            "sys1",
            HOST_A,
            DIGEST_A,
            None,
            false,
        )
        .await
        .unwrap();
        let rows = db.list_aimail_client_addresses("zold").await.unwrap();
        let membership = crate::core::client::membership_hash(&rows);

        // Rebind with a different stable HostID is refused.
        let err = db
            .rebind_aimail_client_addresses(
                "zold",
                "znew",
                &["sys1".to_string()],
                &membership,
                "client:zold",
                HOST_B,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Conflict(ref m) if m.contains("host_id")));

        let moved = db
            .rebind_aimail_client_addresses(
                "zold",
                "znew",
                &["sys1".to_string()],
                &membership,
                "client:zold",
                HOST_A,
            )
            .await
            .unwrap();
        assert_eq!(moved, 1);
        let new_witness = db
            .aimail_client_address_witnesses_cached("znew")
            .await
            .unwrap();
        assert_eq!(new_witness.len(), 1);
        assert_eq!(new_witness[0].host_id, HOST_A);
        assert!(new_witness[0].is_active_at(chrono::Utc::now()));
        assert!(db
            .aimail_client_address_witnesses_cached("zold")
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn manager_transfer_needs_confirmation_and_updates_manager_and_whitelist_atomically() {
        let db = temp_db();
        let email = "agent@example.com";
        db.upsert_domain_addr_meta(email, "sys1", Some("old@example.com"), None, None)
            .await
            .unwrap();
        db.insert_whitelist(
            "sys1",
            email,
            "all",
            "old@example.com",
            "system",
            None,
            Some("Agent <-> Manager"),
        )
        .await
        .unwrap();
        let token_hash = crate::core::api::auth::sha256_hex("mgr-token");
        let expires = in_days(1);
        let pending = db
            .create_manager_transfer(
                "sys1",
                email,
                "old@example.com",
                "new@example.com",
                &token_hash,
                &expires,
            )
            .await
            .unwrap();
        assert_eq!(pending.state, "pending");
        assert_eq!(
            db.get_domain_addr_meta(email)
                .await
                .unwrap()
                .unwrap()
                .manager_address,
            "old@example.com",
            "the old manager remains in effect until confirmation"
        );
        // Duplicate pending is refused.
        assert!(matches!(
            db.create_manager_transfer(
                "sys1",
                email,
                "old@example.com",
                "other@example.com",
                &token_hash,
                &expires,
            )
            .await,
            Err(AppError::Conflict(_))
        ));

        // Wrong sender or token: failed, manager unchanged, pending remains.
        for (sender, token) in [
            ("wrong@example.com", token_hash.as_str()),
            ("new@example.com", "bm90LXRoZS10b2tlbg"),
        ] {
            let outcome = db
                .confirm_manager_transfer(email, sender, token)
                .await
                .unwrap();
            assert!(matches!(outcome, ManagerTransferOutcome::Failed { .. }));
            assert_eq!(
                db.get_domain_addr_meta(email)
                    .await
                    .unwrap()
                    .unwrap()
                    .manager_address,
                "old@example.com"
            );
        }

        let outcome = db
            .confirm_manager_transfer(email, "new@example.com", &token_hash)
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            ManagerTransferOutcome::Confirmed {
                ref old_manager,
                ref new_manager,
                ..
            } if old_manager == "old@example.com" && new_manager == "new@example.com"
        ));
        assert_eq!(
            db.get_domain_addr_meta(email)
                .await
                .unwrap()
                .unwrap()
                .manager_address,
            "new@example.com"
        );
        assert!(db
            .get_whitelist("sys1", email, "old@example.com")
            .await
            .unwrap()
            .is_none());
        let new_whitelist = db
            .get_whitelist("sys1", email, "new@example.com")
            .await
            .unwrap()
            .expect("new manager whitelist entry");
        assert_eq!(new_whitelist.direction, "all");
        assert!(db
            .get_pending_manager_transfer(email)
            .await
            .unwrap()
            .is_none());
        let confirmed: String = db
            .call(move |conn| {
                conn.query_row(
                    "SELECT state FROM manager_transfers WHERE address = ?1",
                    params![email],
                    |r| r.get(0),
                )
                .map_err(Into::into)
            })
            .await
            .unwrap();
        assert_eq!(confirmed, "confirmed");

        // Platform recovery is audited and cancels any pending transfer.
        let recovered = db
            .recover_address_manager(email, "recover@example.com", "platform:1", "break glass")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.old_manager, "new@example.com");
        assert_eq!(
            db.get_domain_addr_meta(email)
                .await
                .unwrap()
                .unwrap()
                .manager_address,
            "recover@example.com"
        );
        let audit_rows: i64 = db
            .call(|conn| {
                conn.query_row("SELECT COUNT(*) FROM manager_recoveries", [], |r| r.get(0))
                    .map_err(Into::into)
            })
            .await
            .unwrap();
        assert_eq!(audit_rows, 1);
    }

    #[tokio::test]
    async fn manager_transfer_cancel_and_expiry() {
        let db = temp_db();
        let email = "agent@example.com";
        db.upsert_domain_addr_meta(email, "sys1", Some("old@example.com"), None, None)
            .await
            .unwrap();
        let token_hash = crate::core::api::auth::sha256_hex("mgr-token");
        let expires = in_days(1);
        db.create_manager_transfer(
            "sys1",
            email,
            "old@example.com",
            "new@example.com",
            &token_hash,
            &expires,
        )
        .await
        .unwrap();

        // Non-manager cannot cancel.
        assert!(matches!(
            db.cancel_manager_transfer(email, "new@example.com", Some(&token_hash))
                .await
                .unwrap(),
            ManagerTransferOutcome::Failed { .. }
        ));
        assert!(matches!(
            db.cancel_manager_transfer(email, "old@example.com", Some("wronghash"))
                .await
                .unwrap(),
            ManagerTransferOutcome::Failed { .. }
        ));
        assert!(matches!(
            db.cancel_manager_transfer(email, "old@example.com", None)
                .await
                .unwrap(),
            ManagerTransferOutcome::Cancelled { .. }
        ));
        assert_eq!(
            db.get_domain_addr_meta(email)
                .await
                .unwrap()
                .unwrap()
                .manager_address,
            "old@example.com"
        );
        assert!(matches!(
            db.confirm_manager_transfer(email, "new@example.com", &token_hash)
                .await
                .unwrap(),
            ManagerTransferOutcome::Failed { .. }
        ));

        // Expired pending transfer: confirm marks it expired and fails.
        let past = (chrono::Utc::now() - chrono::Duration::hours(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        db.create_manager_transfer(
            "sys1",
            email,
            "old@example.com",
            "new@example.com",
            &token_hash,
            &past,
        )
        .await
        .unwrap();
        let outcome = db
            .confirm_manager_transfer(email, "new@example.com", &token_hash)
            .await
            .unwrap();
        assert!(
            matches!(outcome, ManagerTransferOutcome::Failed { ref reason } if reason.contains("expired"))
        );
        let state: String = db
            .call(move |conn| {
                conn.query_row(
                    "SELECT state FROM manager_transfers WHERE address = ?1 ORDER BY created_at DESC LIMIT 1",
                    params![email],
                    |r| r.get(0),
                )
                .map_err(Into::into)
            })
            .await
            .unwrap();
        assert_eq!(state, "expired");
    }

    #[tokio::test]
    async fn budgeted_pending_query_stops_at_the_byte_budget() {
        let db = temp_db();
        db.commit_address_workspace_binding(
            "asid_x",
            "a@example.com",
            "shared_addr_1",
            HOST_A,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        let payload = format!("{{\"body\":\"{}\"}}", "x".repeat(10_000));
        for _ in 0..20 {
            db.insert_pending_delivery(
                "shared_addr_1",
                "example.com",
                "a@example.com",
                "{}",
                &payload,
            )
            .await
            .unwrap();
        }
        let all = db
            .list_pending_for_aimail_client_budgeted("asid_x", 20, 0)
            .await
            .unwrap();
        assert_eq!(all.len(), 20);
        let budgeted = db
            .list_pending_for_aimail_client_budgeted("asid_x", 20, 31 * 1024)
            .await
            .unwrap();
        assert_eq!(budgeted.len(), 3);
        let next = db
            .list_pending_for_aimail_client_budgeted("asid_x", 20, 1)
            .await
            .unwrap();
        assert_eq!(next.len(), 1);
    }

    #[tokio::test]
    async fn address_transfer_records_old_and_new_client() {
        let db = temp_db();
        db.bind_aimail_client_address("z6MkOldClient", "a@example.com", "shared_addr_1", HOST_A)
            .await
            .unwrap();
        db.bind_aimail_client_address("z6MkNewClient", "a@example.com", "shared_addr_1", HOST_B)
            .await
            .unwrap();

        let conn = db.pool.get().unwrap();
        let (address, old_client, new_client, system_id): (String, String, String, String) = conn
            .query_row(
                "SELECT address, old_client_id, new_client_id, system_id
                 FROM aimail_client_transfers",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(address, "a@example.com");
        assert_eq!(old_client, "z6MkOldClient");
        assert_eq!(new_client, "z6MkNewClient");
        assert_eq!(system_id, "shared_addr_1");
    }

    #[tokio::test]
    async fn did_nonce_is_single_use_and_ttl_reclaims_it() {
        let db = temp_db();
        let now = 1_700_000_000_000u64;
        assert!(db
            .consume_did_nonce("did:key:zA", "nonce-1", now, 600_000)
            .await
            .unwrap());
        assert!(!db
            .consume_did_nonce("did:key:zA", "nonce-1", now + 1, 600_000)
            .await
            .unwrap());
        assert!(db
            .consume_did_nonce("did:key:zA", "nonce-1", now + 600_001, 600_000)
            .await
            .unwrap());
        assert!(db
            .consume_did_nonce("did:key:zB", "nonce-1", now, 600_000)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn did_binding_purpose_is_readable() {
        let db = temp_db();
        db.insert_did_binding(
            "did:key:zA",
            "Alice@Example.com",
            "mail-signing",
            "anchor-1",
        )
        .await
        .unwrap();
        let binding = db
            .get_did_binding_purpose("did:key:zA", "alice@example.com")
            .await
            .unwrap();
        assert_eq!(
            binding,
            Some(("mail-signing".to_string(), "anchor-1".to_string()))
        );
    }

    #[tokio::test]
    async fn did_bindings_have_one_primary_and_soft_revocation() {
        let db = temp_db();
        db.insert_did_binding("did:key:zA", "alice@example.com", "mail-signing", "a1")
            .await
            .unwrap();
        db.insert_did_binding("did:key:zB", "alice@example.com", "mail-signing", "a2")
            .await
            .unwrap();
        let bindings = db
            .list_did_bindings("alice@example.com", "mail-signing")
            .await
            .unwrap();
        assert_eq!(bindings.len(), 2);
        assert!(bindings
            .iter()
            .any(|b| b.did == "did:key:zA" && b.is_primary));
        assert!(bindings
            .iter()
            .any(|b| b.did == "did:key:zB" && !b.is_primary));
        assert!(db
            .set_primary_did_binding("alice@example.com", "mail-signing", "did:key:zB")
            .await
            .unwrap());
        let primary = db
            .get_primary_did_binding("alice@example.com", "mail-signing")
            .await
            .unwrap();
        assert_eq!(primary, Some(("did:key:zB".to_string(), "a2".to_string())));
        assert!(db
            .revoke_did_binding("did:key:zB", "alice@example.com", "mail-signing")
            .await
            .unwrap());
        assert!(db
            .get_did_binding_purpose("did:key:zB", "alice@example.com")
            .await
            .unwrap()
            .is_none());
        let bindings = db
            .list_did_bindings("alice@example.com", "mail-signing")
            .await
            .unwrap();
        assert!(bindings
            .iter()
            .any(|b| b.did == "did:key:zB" && !b.active && !b.is_primary));
    }

    #[tokio::test]
    async fn domain_control_anchor_state_is_stored_and_updated() {
        let db = temp_db();
        db.upsert_domain_control(
            "example.com",
            "anchor-domain",
            "_email-verification.example.com",
            "ev-anchor=chain:anchor-domain",
            Some(1_900_000_000),
        )
        .await
        .unwrap();
        let row = db.get_domain_control("example.com").await.unwrap().unwrap();
        assert_eq!(row.anchor_id, "anchor-domain");
        assert_eq!(row.txt_name, "_email-verification.example.com");
        assert_eq!(row.state, "pending");
        db.set_domain_control_state("example.com", true, None)
            .await
            .unwrap();
        let row = db.get_domain_control("example.com").await.unwrap().unwrap();
        assert_eq!(row.state, "verified");
        assert!(row.verified_at.is_some());
        db.set_domain_control_state("example.com", false, Some("txt missing"))
            .await
            .unwrap();
        let row = db.get_domain_control("example.com").await.unwrap().unwrap();
        assert_eq!(row.state, "failed");
        assert_eq!(row.last_error.as_deref(), Some("txt missing"));
        db.record_domain_control_event("example.com", "reissued", Some("anchor-2"), Some("manual"))
            .await
            .unwrap();
        let events = db
            .list_domain_control_events("example.com", 10)
            .await
            .unwrap();
        assert_eq!(events[0].event, "reissued");
        assert_eq!(events[0].anchor_id.as_deref(), Some("anchor-2"));
    }

    #[tokio::test]
    async fn cancelled_emails_and_pending_rows_are_invisible_to_all_delivery_selectors() {
        let db = temp_db();
        db.insert_email(
            "e-cancelled",
            "sys1",
            "outbound",
            "a@x.test",
            "{\"to\":[\"b@y.test\"]}",
            "subject",
            "body",
            None,
            None,
            None,
            3,
        )
        .await
        .unwrap();
        db.call_tx(|tx| {
            tx.execute(
                "UPDATE emails SET status='ready', send_count=9, max_attempts=1,
                    cancelled_at=1, cancel_reason='host_retired' WHERE id='e-cancelled'",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        assert!(db.claim_ready("e-cancelled").await.unwrap().is_none());
        assert_eq!(db.count_pending_emails().await.unwrap(), 0);
        assert!(db.get_pending_retry_emails(10).await.unwrap().is_empty());
        assert!(db.get_overlimit_emails(10).await.unwrap().is_empty());

        db.insert_email(
            "e-rescue",
            "sys1",
            "outbound",
            "a@x.test",
            "{\"to\":[\"b@y.test\"]}",
            "subject",
            "body",
            None,
            None,
            None,
            3,
        )
        .await
        .unwrap();
        db.call_tx(|tx| {
            tx.execute("UPDATE emails SET cancelled_at=1 WHERE id='e-rescue'", [])?;
            Ok(())
        })
        .await
        .unwrap();
        let future = (chrono::Utc::now() + chrono::Duration::hours(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        assert!(db
            .get_stuck_readying_emails(&future, 10)
            .await
            .unwrap()
            .is_empty());
        assert!(!db.flip_readying_to_ready("e-rescue").await.unwrap());

        let pending_id = db
            .insert_pending_delivery("sys1", "x.test", "a@x.test", "{}", "{}")
            .await
            .unwrap();
        db.call_tx(move |tx| {
            tx.execute(
                "UPDATE pending_deliveries SET cancelled_at=1 WHERE id=?1",
                params![pending_id],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        assert!(db
            .list_pending_deliveries("sys1", 10, None)
            .await
            .unwrap()
            .is_empty());
        assert!(db
            .list_pending_by_email("sys1", "a@x.test", 10)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn profile_pc_rows_are_owner_generation_scoped_and_fence_checked() {
        let db = temp_db();
        let address = "owner@x.test";
        db.call_tx(move |tx| {
            tx.execute(
                "INSERT INTO address_workspace_binding
                    (email_address, system_id, holder_host_id, workspace_binding, mapping_version,
                     state, valid_until, welcome_state, welcome_ready, owner_host_id,
                     mailbox_generation, mailbox_state, mailbox_reset_required, created_at, updated_at)
                 VALUES (?1, 'sys1', ?2, ?3, 1, 'active', NULL, 'sent', 1, ?4, 2, 'active', 0, 'now', 'now')",
                params![address, HOST_A, "00".repeat(32), HOST_A],
            )?;
            tx.execute(
                "INSERT INTO aimail_client_addresses
                    (address, aimail_client_id, system_id, host_id, owner_host_id,
                     mailbox_generation, client_host_binding_id)
                 VALUES (?1, 'profile-owner-test', 'sys1', ?2, ?3, 2, NULL)",
                params![address, HOST_A, HOST_A],
            )?;
            Ok(())
        })
        .await
        .unwrap();

        db.agent_state_put(address, "k", "v", Some(HOST_A), Some(2))
            .await
            .unwrap();
        assert!(db
            .agent_state_get(address, "k", Some(HOST_A), Some(2))
            .await
            .unwrap()
            .is_some());
        assert!(db
            .agent_state_get(address, "k", Some(HOST_A), Some(1))
            .await
            .unwrap()
            .is_none());
        assert!(db
            .agent_state_get(address, "k", None, None)
            .await
            .unwrap()
            .is_none());
        assert!(db
            .agent_state_put(address, "k", "legacy", None, None)
            .await
            .is_err());

        let whitelist = db
            .insert_whitelist_scoped(
                "sys1",
                address,
                "from",
                "sender@y.test",
                "agent",
                None,
                None,
                Some(HOST_A),
                Some(2),
            )
            .await
            .unwrap();
        let (w_owner, w_generation): (Option<String>, Option<i64>) = db
            .call(move |conn| {
                conn.query_row(
                    "SELECT owner_host_id, mailbox_generation FROM whitelists WHERE id=?1",
                    params![whitelist.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(Into::into)
            })
            .await
            .unwrap();
        assert_eq!(w_owner.as_deref(), Some(HOST_A));
        assert_eq!(w_generation, Some(2));

        let inserted = db
            .insert_email(
                "e-owned",
                "sys1",
                "outbound",
                address,
                "{\"to\":[\"b@y.test\"]}",
                "subject",
                "body",
                None,
                None,
                None,
                3,
            )
            .await
            .unwrap();
        assert_eq!(inserted.id, "e-owned");
        let (e_owner, e_generation): (Option<String>, Option<i64>) = db
            .call(|conn| {
                conn.query_row(
                    "SELECT owner_host_id, mailbox_generation FROM emails WHERE id='e-owned'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(Into::into)
            })
            .await
            .unwrap();
        assert_eq!(e_owner.as_deref(), Some(HOST_A));
        assert_eq!(e_generation, Some(2));

        let attachment = db
            .insert_attachment_meta_permission_scoped(
                "att-owned",
                "f.txt",
                Some("text/plain"),
                address,
                None,
                address,
                Some(HOST_A),
                Some(2),
            )
            .await
            .unwrap();
        assert_eq!(attachment.id, "att-owned");
        let (att_owner, att_generation): (Option<String>, Option<i64>) = db
            .call(|conn| {
                conn.query_row(
                    "SELECT owner_host_id, mailbox_generation FROM attachments_meta WHERE id='att-owned'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(Into::into)
            })
            .await
            .unwrap();
        assert_eq!(att_owner.as_deref(), Some(HOST_A));
        assert_eq!(att_generation, Some(2));

        db.call_tx(|tx| {
            tx.execute(
                "INSERT INTO host_retirements
                    (host_id, retirement_id, retired_at, hia_id, hia_state, attestation_state,
                     retirement_state_version, retirement_audit_id, fence_state_version,
                     fence_audit_id, host_key_binding_hash, first_fenced_at, updated_at)
                 VALUES (?1, 'ret-1', 1, 'hia-1', 'retired', 'verified', 1, 1, 1, 1, 'blake2b:h', 1, 1)",
                params![HOST_A],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        assert!(db.claim_ready("e-owned").await.unwrap().is_none());
        assert_eq!(db.count_pending_emails().await.unwrap(), 0);
        assert!(db
            .agent_state_put(address, "k", "after-fence", Some(HOST_A), Some(2))
            .await
            .is_err());
        assert!(db
            .insert_whitelist_scoped(
                "sys1",
                address,
                "from",
                "late@y.test",
                "agent",
                None,
                None,
                Some(HOST_A),
                Some(2),
            )
            .await
            .is_err());
        assert!(db
            .insert_email(
                "e-late",
                "sys1",
                "outbound",
                address,
                "{\"to\":[\"b@y.test\"]}",
                "subject",
                "body",
                None,
                None,
                None,
                3,
            )
            .await
            .is_err());
        assert!(db
            .insert_pending_delivery("sys1", "x.test", address, "{}", "{}")
            .await
            .is_err());
        assert!(db
            .insert_attachment_meta_permission_scoped(
                "att-late",
                "f.txt",
                Some("text/plain"),
                address,
                None,
                address,
                Some(HOST_A),
                Some(2),
            )
            .await
            .is_err());
    }

    #[tokio::test]
    async fn schema_v2_requires_ownership_triggers_and_rejects_ownerless_profile_membership() {
        let db = temp_db();
        db.call_tx(|tx| {
            tx.execute(
                "INSERT INTO address_workspace_binding
                    (email_address, system_id, holder_host_id, workspace_binding, mapping_version,
                     state, valid_until, welcome_state, welcome_ready, owner_host_id,
                     mailbox_generation, mailbox_state, mailbox_reset_required, created_at, updated_at)
                 VALUES ('guard@x.test','sys1','did:key:holder','00',1,'active',NULL,'sent',1,?1,1,'active',0,'now','now')",
                params![HOST_A],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        let rejected = db
            .call_tx(|tx| {
                tx.execute(
                    "INSERT INTO aimail_client_addresses
                        (address, aimail_client_id, system_id, host_id, owner_host_id,
                         mailbox_generation, client_host_binding_id)
                     VALUES ('guard@x.test','client','sys1','did:key:holder',NULL,1,NULL)",
                    [],
                )?;
                Ok(())
            })
            .await;
        assert!(
            rejected.is_err(),
            "Profile membership with NULL owner must be rejected"
        );
        db.call(|conn| {
            conn.execute("DROP TRIGGER trg_member_profile_owner_ins", [])?;
            assert!(verify_v2_required_schema(conn).is_err());
            Ok(())
        })
        .await
        .unwrap();
    }
}
