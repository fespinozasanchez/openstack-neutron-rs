use anyhow::{Context, Result};
use axum_server::tls_rustls::RustlsConfig;
use clap::Parser;
use neutron_api::{AppState, build_router};
use neutron_auth::{KeystoneHttpValidator, TokenValidator};
use neutron_config::NeutronConfig;
use neutron_db::NeutronStore;
use neutron_ovn::{LiveOvnClient, NoopOvnBackend, OvnBackend};
use neutron_policy::PolicyEnforcer;
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tracing::{info, warn};

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            warn!("failed to install Ctrl+C handler: {e}");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                warn!("failed to install SIGTERM handler: {e}");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            info!("received SIGINT, starting graceful shutdown");
        }
        _ = terminate => {
            info!("received SIGTERM, starting graceful shutdown");
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "neutron-rs", about = "OpenStack Neutron 2026.2 API Server in Rust")]
struct Args {
    /// Path to neutron.conf
    #[arg(long, env = "NEUTRON_CONFIG_FILE")]
    config: Option<PathBuf>,

    /// Path to ml2_conf.ini
    #[arg(long, env = "NEUTRON_ML2_CONFIG_FILE")]
    ml2_config: Option<PathBuf>,

    /// Override bind address (host:port)
    #[arg(long, env = "NEUTRON_BIND_ADDR")]
    bind: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let mut cfg = if let Some(ref conf) = args.config {
        NeutronConfig::load_files(conf, args.ml2_config.as_ref())
            .context("failed to load Neutron configuration")?
    } else {
        let mut c = NeutronConfig::default();
        c.apply_env_overrides();
        c
    };
    if let Some(bind) = args.bind {
        cfg.bind_addr = bind;
    }

    let tls_enabled = cfg.tls_cert_file.is_some() && cfg.tls_key_file.is_some();
    info!(
        bind_addr = %cfg.bind_addr,
        core_plugin = %cfg.core_plugin,
        service_plugins = ?cfg.service_plugins,
        tls = tls_enabled,
        "starting neutron-rs (OpenStack 2026.2)"
    );

    let db = if !cfg.database_url.is_empty() {
        Some(
            NeutronStore::connect(&cfg.database_url, cfg.database_ssl_ca.as_deref())
                .await
                .context("failed to connect to Neutron MariaDB")?,
        )
    } else {
        warn!("No database_url configured; running in stateless mode");
        None
    };

    let validator: Arc<dyn TokenValidator> = Arc::new(
        KeystoneHttpValidator::new(
            cfg.keystone_auth_url.clone(),
            cfg.keystone_ssl_ca.as_deref(),
            cfg.token_cache_ttl_secs,
        )
        .context("failed to initialize Keystone token validator")?,
    );

    let ovn: Arc<dyn OvnBackend> = if !cfg.ovn_nb_connections.is_empty() {
        info!(
            nb = ?cfg.ovn_nb_connections,
            sb = ?cfg.ovn_sb_connections,
            "enabling live OVN OVSDB backend"
        );
        Arc::new(LiveOvnClient::new(
            cfg.ovn_nb_connections.clone(),
            cfg.ovn_sb_connections.clone(),
        ))
    } else {
        warn!("No OVN NB connection configured; using NoopOvnBackend");
        Arc::new(NoopOvnBackend)
    };

    let state = AppState::new(
        cfg.clone(),
        db,
        validator,
        PolicyEnforcer::default(),
        ovn,
    );

    if !cfg.ovn_sb_connections.is_empty() {
        neutron_api::nova_notifier::spawn_sb_port_status_watcher(state.clone());
    }

    let app = build_router(state);
    let addr: SocketAddr = cfg
        .bind_addr
        .parse()
        .with_context(|| format!("invalid bind_addr: {}", cfg.bind_addr))?;

    if let (Some(cert), Some(key)) = (&cfg.tls_cert_file, &cfg.tls_key_file) {
        let tls_cfg = RustlsConfig::from_pem_file(cert, key)
            .await
            .with_context(|| format!("failed to load TLS cert={cert} key={key}"))?;
        let handle = axum_server::Handle::new();
        let shutdown_handle = handle.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            shutdown_handle.graceful_shutdown(Some(Duration::from_secs(5)));
        });
        info!(%addr, "listening with native rustls TLS");
        axum_server::bind_rustls(addr, tls_cfg)
            .handle(handle)
            .serve(app.into_make_service())
            .await?;
    } else {
        info!(%addr, "listening on plain HTTP");
        let listener = tokio::net::TcpListener::bind(addr).await?;
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
    }

    Ok(())
}
