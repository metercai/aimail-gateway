use std::path::PathBuf;
use std::sync::Arc;
use tokio::signal;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::info;

use aimail_base::core::config::Config;
use aimail_base::core::errors::AppResult;
use aimail_base::core::host_authority::HostAuthority;
use aimail_base::core::storage::Database;

use aimail_base::core::api::http::create_router;
use aimail_base::core::api::monitor::Metrics;
use aimail_base::core::strategy::RouterHook;

/// aimail-gateway server: SMTP, HTTP, and retry worker.
pub struct Server {
    config: Config,
    db: Database,
    metrics: Arc<Metrics>,
    /// Activation code encryption key.
    pub base_key: std::sync::OnceLock<[u8; 32]>,
    /// ServiceID loaded before the database was opened. Passed to the anchor
    /// source so it does not have to reopen/bootstrap the identity.
    service_verification_method: Option<String>,
    /// Gateway process Host authority, when `[host].enabled` is configured.
    host_authority: Option<Arc<HostAuthority>>,
}

impl Server {
    /// Create a new server instance.
    pub fn new(
        config: Config,
        db_path: PathBuf,
        db_key: Option<&str>,
        service_verification_method: Option<String>,
    ) -> AppResult<Self> {
        info!(db_path = ?db_path, "Opening database");

        if db_key.is_some() {
            info!(
                "Database encryption enabled (SQLCipher AES-256-CBC, key derived from ServiceID)"
            );
        }

        let db = Database::open(&db_path, 25, db_key)?;
        // Neutral prefix: the version string identifies the binary, not an edition.
        let metrics = Arc::new(Metrics::with_version(concat!(
            "gateway-",
            env!("GIT_VERSION")
        )));

        Ok(Self {
            config,
            db,
            metrics,
            base_key: std::sync::OnceLock::new(),
            service_verification_method,
            host_authority: None,
        })
    }

    /// Attach the Gateway process Host authority opened by the startup path.
    #[must_use]
    pub fn with_host_authority(mut self, authority: Option<Arc<HostAuthority>>) -> Self {
        self.host_authority = authority;
        self
    }

    /// Return a shared reference to the underlying database.
    pub fn db(&self) -> &Database {
        &self.db
    }

    /// Provision the startup API-key leaves from ServiceID-derived credentials.
    ///
    /// Base Gateway uses this path so its `admin_key`/`system_key` are leaves of
    /// the same ServiceID root as the DB/Seal/Code keys.
    pub async fn setup_admin_key_with_credentials(
        &self,
        admin_key: &str,
        system_key: &str,
    ) -> AppResult<aimail_base::core::server::AdminKeys> {
        aimail_base::core::server::setup_admin_key_with_credentials(
            &self.db,
            &self.config,
            Arc::new(aimail_base::base::strategy::BaseSystemStore),
            true,
            admin_key,
            system_key,
        )
        .await
    }

    /// Seed `admin.domains` into `system_domains` under the bootstrap system.
    /// Existing rows are never overwritten or deleted; this is a bootstrap
    /// convenience layered on top of the runtime domain API.
    pub async fn seed_config_domains(&self, system_id: &str) -> AppResult<usize> {
        let mut inserted = 0usize;
        for raw in &self.config.admin.domains {
            let Some(domain) = aimail_base::core::api::activation::normalize_bare_domain(raw)
            else {
                continue;
            };
            // Config only carries the bare domain; id/webhook/ownership are
            // managed through the runtime domain API after the first seed.
            let id = format!("cfg-{domain}");
            if self
                .db
                .seed_system_domain_if_absent(&id, system_id, &domain, None, None)
                .await?
            {
                inserted += 1;
                info!(domain = %domain, system_id = %system_id, "Config domain seeded");
            }
        }
        Ok(inserted)
    }

    /// At startup, seal the DB's historical plaintext credential material in place (idempotent).
    pub async fn reseal_credentials(&self) -> AppResult<(usize, usize)> {
        self.db.reseal_api_keys().await
    }

    /// For the startup fail-closed check: the number of sealed credential rows in the DB.
    pub async fn count_sealed_credentials(&self) -> AppResult<usize> {
        self.db.count_sealed_api_keys().await
    }

    pub async fn run(self) -> AppResult<()> {
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            info!(
                operation = "shutdown_signal",
                "Shutdown signal received. Initiating graceful shutdown..."
            );
            cancel_clone.cancel();
        });

        self.run_with_cancel(cancel).await
    }

    /// Start services and run until cancelled.
    pub async fn run_with_cancel(self, cancel: CancellationToken) -> AppResult<()> {
        let (trigger_tx, trigger_rx) = mpsc::channel::<String>(self.config.smtp.channel_capacity);

        let db = self.db;
        let metrics = self.metrics;
        let config = self.config;
        let service_verification_method = self.service_verification_method;
        let host_authority = self.host_authority;

        let endpoint = aimail_base::core::server::api_endpoint_url(&config);
        info!(%endpoint, "HTTP API endpoint");

        if config.webhook.allow_private_targets {
            info!(
                operation = "webhook_private_targets_enabled",
                "D3: [webhook] allow_private_targets = true — webhook delivery to \
                 loopback/private/link-local/ULA targets is PERMITTED. This weakens the \
                 blind-SSRF defence; keep it off unless this gateway runs a private \
                 single-machine deployment."
            );
        }

        let db_arc = Arc::new(db.clone());

        let system_store: Arc<dyn aimail_base::core::strategy::SystemStore> =
            Arc::new(aimail_base::base::strategy::BaseSystemStore);

        let dns_resolver = aimail_base::core::server::create_dns_resolver(&config)?;
        let chain_anchor_transport = if config.chain_anchor.enabled {
            Some(
                aimail_base::core::config::build_chain_owner_transport_config(
                    &config.chain_owner_transport,
                    &config.chain_anchor.endpoint,
                    config.host_lifecycle.request_timeout_secs,
                )
                .map_err(aimail_base::core::errors::AppError::Config)?,
            )
        } else {
            None
        };
        let anchor_client = aimail_base::core::anchor::from_config_with_anchor_roots_and_transport(
            &config.chain_anchor,
            service_verification_method.as_deref(),
            host_authority
                .as_ref()
                .map(|authority| authority.host_context()),
            Some(
                &config
                    .gateway_address_authority
                    .chain_owner_anchor_proof_roots,
            ),
            chain_anchor_transport,
        )
        .await?;
        if let (Some(authority), Some(client)) = (&host_authority, &anchor_client) {
            if let Some(registry) = client.service_identity_registry() {
                let trust_roots =
                    authority
                        .host_context()
                        .trust_roots()
                        .await
                        .map_err(|error| {
                            aimail_base::core::errors::AppError::Config(format!(
                                "read Gateway Host trust roots for ServiceSigner: {error}"
                            ))
                        })?;
                let resolver =
                    Arc::new(chain_sdk::ChainDidWebResolver::new().map_err(|error| {
                        aimail_base::core::errors::AppError::Config(format!(
                            "build did:web resolver for ServiceSigner: {error}"
                        ))
                    })?);
                authority.install_verified_service_signer(registry, resolver, trust_roots)?;
            }
        }
        // Frozen 04 Profile runtime: build only from explicit trust configuration and the
        // configured Gateway ServiceIdentity. Missing roots leave the runtime absent; Profile
        // routes then fail closed while non-Profile operator routes remain available.
        let profile_runtime = if let (Some(authority), Some(client)) =
            (host_authority.as_ref(), anchor_client.as_ref())
        {
            match authority.service_identity() {
                Some(identity) => match aimail_base::core::profile::ProfileRuntime::from_config(
                    &config,
                    (*db_arc).clone(),
                    identity,
                    Some(authority.clone()),
                    Some(client.clone()),
                ) {
                    Ok(runtime) => Some(runtime),
                    Err(error) => {
                        tracing::warn!(
                            operation = "profile_runtime_unavailable",
                            error = %error,
                            "Profile Host lifecycle runtime is not configured; Profile routes will fail closed"
                        );
                        None
                    }
                },
                None => None,
            }
        } else {
            None
        };
        if profile_runtime.is_none() {
            // Legacy ownerless operation may boot without the Profile runtime, but never when
            // durable Profile ownership exists or when the operator configured Profile trust.
            // Starting anyway would let legacy PC auth fall back past an owner boundary.
            let owner_bound = db_arc
                .database_has_owner_bound_profile_state()
                .await
                .map_err(|error| {
                    aimail_base::core::errors::AppError::Config(format!(
                        "inspect Profile-owned state during startup: {error}"
                    ))
                })?;
            let profile_configured = !config
                .gateway_address_authority
                .chain_owner_anchor_proof_roots
                .is_empty()
                || !config
                    .gateway_address_authority
                    .gateway_service_id
                    .trim()
                    .is_empty()
                || !config
                    .host_lifecycle
                    .chain_owner_attestation_signer_dids
                    .is_empty()
                || !config
                    .host_lifecycle
                    .address_holder_host_id
                    .trim()
                    .is_empty();
            if owner_bound || profile_configured {
                return Err(aimail_base::core::errors::AppError::Config(
                    "Profile runtime/trust is unavailable but Profile ownership or Profile                      configuration is present; refusing to start fail-open"
                        .into(),
                ));
            }
        }
        if let Some(runtime) = &profile_runtime {
            // Startup is a readiness gate: the configured issuer must be a registered,
            // correctly scoped, active service issuer before the Gateway serves Profile routes.
            runtime.ensure_issuer_current().await.map_err(|error| {
                aimail_base::core::errors::AppError::Config(format!(
                    "Profile Gateway issuer currentness check failed at startup: {} {}",
                    error.code,
                    error.detail.unwrap_or_default()
                ))
            })?;
            if let Err(error) = runtime.poll_owned_hosts().await {
                tracing::warn!(
                    operation = "profile_startup_reconcile_failed",
                    error = %error,
                    "startup Host lifecycle reconciliation did not complete"
                );
            }
            if let Err(error) = runtime.rescan_cleanup_jobs().await {
                tracing::warn!(
                    operation = "profile_startup_cleanup_rescan_failed",
                    error = %error,
                    "startup cleanup rescan did not complete"
                );
            }
        }
        let mut factories =
            aimail_base::core::email::factory::MailFactories::new_with_signature_auth(
                db_arc.clone(),
                &config.storage.path,
                system_store.clone(),
                config.api.signature_window_secs,
                config.api.replay_protection,
                config.webhook.allow_private_targets,
            );
        if let Some(runtime) = &profile_runtime {
            factories = factories.with_profile_runtime(runtime.clone());
        }
        if let Some(client) = &anchor_client {
            factories = factories.with_anchor_client(client.clone());
        }
        if let Some(client) = &anchor_client {
            factories = factories.with_anchor_client(client.clone());
        }
        if let Some(authority) = host_authority {
            factories = factories.with_host_authority(authority);
        }
        factories = factories.with_fresh_install(config.m3.fresh_install);
        let extensions = Arc::new(aimail_base::core::strategy::ExtensionProviders::base());
        let http_state = aimail_base::core::api::types::HttpState {
            // D9: the [api] signature window (default 120 s) and the optional
            // replay cache are wired into the shared env factory here — the
            // single production wiring point for API request authentication.
            factories,
            metrics: metrics.clone(),
            config: config.clone(),
            trigger_tx: trigger_tx.clone(),
            extensions: extensions.clone(),
            dns_resolver: Some(dns_resolver.clone()),
            domain_control_resolver: Some(std::sync::Arc::new(
                aimail_base::core::domain_control::HickoryTxt(dns_resolver.clone()),
            )),
            send_deduper: aimail_base::core::api::dedup::SendDeduper::new(
                std::time::Duration::from_secs(config.retry.send_dedupe_window_secs),
                4096,
            ),
            delivery_slot: aimail_base::core::api::types::SingleSlotLock::new(),
            sse_slots: {
                let max = config.http.max_sse_connections;
                Arc::new(tokio::sync::Semaphore::new(if max == 0 {
                    tokio::sync::Semaphore::MAX_PERMITS
                } else {
                    max
                }))
            },
            anchor_client,
            health_extra: None,
        };

        // ── Register interceptors (a2a_board, [WHOAMI]) ──
        aimail_base::core::server::register_stranger_interceptor(&http_state);
        aimail_base::core::server::register_board_interceptors(&http_state);
        let base_hook: Arc<dyn RouterHook> = Arc::new(aimail_base::base::strategy::BaseRouterHook(
            http_state.clone(),
        ));
        let router_hook: Arc<dyn RouterHook> = base_hook;
        // SMTP inbound handler: pure business logic — no security layer, no
        // rate limits, no TLS (those concerns live outside this path).
        let smtp_handler = aimail_base::core::smtp::receiver::ConnectionHandler::new(
            Arc::new(config.clone()),
            http_state.factories.email.clone(),
            http_state.factories.attachment.clone(),
            http_state.trigger_tx.clone(),
            http_state.metrics.clone(),
        );
        let smtp_handle =
            aimail_base::core::server::spawn_smtp(&http_state, smtp_handler, cancel.clone())?;

        // Clone http_state before create_router moves it
        let http_state_for_worker = http_state.clone();
        let http_state_for_activation = http_state.clone();
        let router = create_router(http_state, router_hook, None, None, None, None);
        // Base standalone activation API (advanced mounts its own; it never
        // calls this function, so there is no duplicate-route conflict).
        let router = router.merge(aimail_base::core::api::activation::base_activation_router(
            http_state_for_activation,
        ));
        let router = router.layer(axum::middleware::from_fn(
            aimail_base::core::api::route_manifest::manifest_guard,
        ));

        let profile_worker = profile_runtime.clone().map(|runtime| {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                runtime.run_background(cancel).await;
            })
        });
        let retry_handle = aimail_base::core::server::spawn_retry_worker(
            &http_state_for_worker,
            trigger_rx,
            cancel.clone(),
        );
        let http_handle =
            aimail_base::core::server::spawn_http_single_port(router, &config, cancel.clone());

        let cleanup_handle = aimail_base::core::server::spawn_cleanup_worker(
            db_arc.clone(),
            config.webhook.pending_ttl_hours,
            cancel.clone(),
        );
        // First-activation welcome delivery (woken by activation, periodic scan fallback).
        // The worker exits on the shared cancellation token and is not part of
        // `wait_for_services` (keeps the shared shutdown API stable for other editions).
        let _welcome_handle =
            aimail_base::core::server::spawn_welcome_worker(&http_state_for_worker, cancel.clone());

        // D5: batch-flush last_used_at (30 s cadence). The worker exits on
        // cancel WITHOUT flushing; the final flush runs below, after the
        // services have drained.
        let last_used_tracker = http_state_for_worker
            .factories
            .email
            .env_factory
            .last_used_tracker()
            .clone();
        let last_used_handle = aimail_base::core::server::spawn_last_used_flush_worker(
            db_arc.clone(),
            last_used_tracker.clone(),
            30,
            cancel.clone(),
        );

        let shutdown = aimail_base::core::cli::graceful::wait_for_services(
            cancel,
            http_handle,
            smtp_handle,
            retry_handle,
            cleanup_handle,
        )
        .await;

        if let Some(handle) = profile_worker {
            if tokio::time::timeout(std::time::Duration::from_secs(5), handle)
                .await
                .is_err()
            {
                tracing::warn!(operation = "profile_worker_shutdown_timeout");
            }
        }

        // D5: final flush — the HTTP server is fully down (wait_for_services
        // awaited it), so no new notes can arrive while this writes; every
        // key used during the run is now persisted.
        if let Err(_e) =
            tokio::time::timeout(std::time::Duration::from_secs(5), last_used_handle).await
        {
            tracing::warn!(
                operation = "last_used_flush_worker_join_timeout",
                "last_used flush worker did not exit in time"
            );
        }
        if let Err(e) =
            aimail_base::core::server::last_used_flush_once(&db_arc, &last_used_tracker).await
        {
            tracing::warn!(
                operation = "last_used_final_flush_failed",
                error = %e,
                "final last_used_at flush failed"
            );
        }

        shutdown
    }
}

// ── Shutdown Signal ──────────────────────────────────────────────────

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    async {
        let mut term = signal::unix::signal(signal::unix::SignalKind::terminate()).unwrap();
        tokio::select! {
            _ = signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    .await;

    #[cfg(not(unix))]
    {
        let _ = signal::ctrl_c().await;
    }
}
