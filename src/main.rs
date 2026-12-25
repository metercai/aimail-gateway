//! aimail-gateway CLI entry point.

mod server;

use clap::Parser;
use std::fs;
use std::sync::Arc;

use aimail_base::core::cli::daemon;
use aimail_base::core::cli::{cmd_status, cmd_stop, init_tracing, Cli, Commands};
use aimail_base::core::errors::{AppError, AppResult};

pub use aimail_base::core::config::Config;
pub use aimail_base::core::email::factory::{AttachmentFactory, EmailFactory};
pub use aimail_base::core::factory::EnvFactory;
pub use aimail_base::core::storage::Database;
pub use server::Server;

#[tokio::main]
async fn main() -> AppResult<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();

    // ── Test config mode: validate & exit ──────────────────────────
    if cli.test_config {
        return cmd_test_config(&cli);
    }

    match cli.command.as_ref().unwrap_or(&Commands::Start) {
        Commands::Start => cmd_start(&cli).await,
        Commands::Stop => cmd_stop(&cli.pid_file),
        Commands::Restart => {
            cmd_stop(&cli.pid_file)?;
            cmd_start(&cli).await
        }
        Commands::Status => cmd_status("aimail-gateway", &cli.pid_file),
    }
}

async fn cmd_start(cli: &Cli) -> AppResult<()> {
    // Daemonize
    if daemon::daemonize(cli)? {
        return Ok(());
    }

    // Check for existing instance
    daemon::check_existing_pid(&cli.pid_file)?;

    // Load configuration
    let config_path = cli.config.to_string_lossy().to_string();
    let mut config = aimail_base::core::config::load(&config_path)?;

    // Apply CLI overrides
    if let Some(ref db_path) = cli.db {
        config.storage.path = db_path.clone();
    }
    if let Some(ref addr) = cli.port {
        config.smtp.bind = addr.clone();
    }
    if let Some(ref level) = cli.log_level {
        config.logging.level = level.clone();
    }

    // Clamp attachment size
    daemon::clamp_attachment_size(&mut config);

    // Initialize tracing
    init_tracing(&config.logging, None);

    tracing::info!(
        operation = "app_start",
        version = concat!("gateway-", env!("CARGO_PKG_VERSION")),
        commit = env!("GIT_VERSION"),
        "Starting"
    );

    // The ServiceID is the sole startup root for every deployment shape
    // (base Gateway, Advanced Gateway, Advanced/standalone). It must be loaded
    // before the database is opened: DB, Seal, Code, admin and system keys are
    // all derived from it.
    let service_identity = Arc::new(
        aimail_base::core::service_identity::ServiceIdentity::load(
            &config,
            true,
            aimail_base::core::service_identity::RootDomain::Gateway,
        )
        .await?,
    );
    tracing::info!(
        operation = "service_identity_loaded",
        service_verification_method = %service_identity.service_verification_method,
        domain = "gateway",
        "ServiceID runtime root loaded"
    );
    let root_keys = service_identity.derive_runtime_keys().await?;
    let host_authority = aimail_base::core::host_authority::HostAuthority::from_config(
        &config.host,
        service_identity.clone(),
    )
    .await?;
    if let Some(authority) = &host_authority {
        tracing::info!(
            operation = "host_identity_loaded",
            host_id = %authority.host_context().host_id(),
            host_key_binding_hash = %authority.host_context().current_host_key_binding().binding_hash(),
            mode = ?config.host.mode,
            address_authority = authority.address_issuer_did().is_some(),
            "Gateway Host identity loaded"
        );
    }
    // Seal is a ServiceID leaf. Initialise it before provisioning credentials.
    aimail_base::core::api::seal::init_key(root_keys.seal_key);

    // Write PID and log
    daemon::write_pid_and_log(&cli.pid_file, &config)?;

    // Create server
    let db_path = config.storage.db_path();
    // Platform admin API-key file (a ServiceID-derived Bearer leaf, not a
    // root): in production point it outside the DB directory (e.g.
    // /etc/aimail/admin.key, 0600 root); when unset, the historical location
    // <db>.admin_key is kept (tests/CI only).
    let key_path: std::path::PathBuf =
        config.storage.admin_key_file.clone().unwrap_or_else(|| {
            std::path::PathBuf::from(format!("{}.admin_key", db_path.display()))
        });
    if key_path.parent() == db_path.parent() {
        tracing::warn!(
            operation = "admin_key_colocated",
            path = %key_path.display(),
            "platform admin API key sits in the same directory as the database — a backup of that directory would leak the administrative Bearer; move it (e.g. /etc/aimail/admin.key, 0600 root)"
        );
    }

    // DB encryption uses the ServiceID-derived DB leaf. The root is already
    // available before the database is opened, so there is no plaintext-window
    // fallback when encryption is enabled.
    let db_key: Option<String> = if config.storage.encryption {
        Some(root_keys.db_key_hex.clone())
    } else {
        None
    };

    // Captured before `config`/`db_path` are moved into the server: the key files live
    // next to them by default (see the persistence helper below).
    let system_key_file_cfg = config.storage.system_key_file.clone();
    let storage_dir = config.storage.path.clone();
    let db_path_owned = db_path.clone();

    let server = server::Server::new(
        config,
        db_path,
        db_key.as_deref(),
        Some(service_identity.service_verification_method.clone()),
    )?
    .with_host_authority(host_authority);
    let _ = server.base_key.set(root_keys.code_key);

    // Provision admin/system API Bearer leaves from the ServiceID root.
    let keys = server
        .setup_admin_key_with_credentials(&root_keys.admin_key, &root_keys.system_key)
        .await?;
    // Config bootstrap domains: insert missing rows only; never overwrite API state.
    let seeded = server.seed_config_domains(&keys.system_id).await?;
    if seeded > 0 {
        tracing::info!(count = seeded, "Config bootstrap domains seeded");
    }

    // ── Persist both keys + announce the agent-side one (2026-09-26 owner ruling) ──
    // Shared helper so every binary that provisions keys behaves and speaks identically:
    // the admin key stays on the gateway side, the system key is what an agent host uses
    // (`aimail install -k`).
    let banner = aimail_base::core::server::persist_provisioned_keys(
        Some(&key_path),
        system_key_file_cfg.as_deref(),
        &storage_dir,
        &db_path_owned,
        &keys,
    );
    if !banner.is_empty() {
        print!("{banner}");
    }

    // ── stored credential material sealing (ServiceID seal leaf) ─────────────────────────────
    if !aimail_base::core::api::seal::loaded() {
        tracing::warn!(
            operation = "seal_key_unavailable",
            "ServiceID seal key unavailable — credential material cannot be sealed or opened"
        );
    }
    // fail closed: the DB already holds sealed material but the ServiceID key is unavailable => refuse to start
    let sealed_rows = server.count_sealed_credentials().await?;
    if let Err(e) = aimail_base::core::api::seal::ensure_loaded(sealed_rows > 0) {
        tracing::error!(operation = "seal_fail_closed", error = %e, "refusing to start");
        return Err(aimail_base::core::errors::AppError::Internal(e));
    }
    // idempotent migration: historical plaintext hashes are sealed in place (interruptible/re-runnable; the code accepts both forms => rollback possible)
    match server.reseal_credentials().await {
        Ok((done, already)) => tracing::info!(
            operation = "credential_reseal",
            sealed = done,
            already_sealed = already,
            "credential material sealed at rest"
        ),
        Err(e) => tracing::warn!(operation = "credential_reseal_failed", error = %e,
            "credential reseal skipped (will retry next start)"),
    }

    let result = server.run().await;

    // Clean up PID file on exit
    let _ = fs::remove_file(&cli.pid_file);

    result
}

// ── Test config ────────────────────────────────────────────────────────

fn cmd_test_config(cli: &Cli) -> AppResult<()> {
    let config_path = cli.config.to_string_lossy();
    eprintln!("Testing configuration: {}", config_path);

    let raw = std::fs::read_to_string(config_path.as_ref())
        .map_err(|e| AppError::Config(format!("cannot read {}: {}", config_path, e)))?;

    let config: Config =
        toml::from_str(&raw).map_err(|e| AppError::Config(format!("TOML parse error: {e}")))?;

    config.validate()?;

    eprintln!(
        "Config OK — hostname={}, smtp={}, http={}, storage={}",
        config.smtp.hostname.as_deref().unwrap_or("(unset)"),
        config.smtp.bind,
        config.http.bind,
        config.storage.path.display(),
    );
    Ok(())
}
