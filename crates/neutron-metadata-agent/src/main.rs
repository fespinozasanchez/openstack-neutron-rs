//! Standalone `neutron-ovn-metadata-agent-rs` daemon serving the OVN metadata
//! Unix domain socket proxy with raw-byte responses and HMAC-SHA256 signing.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use neutron_config::NeutronConfig;
use neutron_metadata_agent::{
    OvnSbPortLookup, ReqwestMetadataForwarder, handle_unix_connection,
};
use tokio::net::UnixListener;
use tokio::sync::watch;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "neutron-ovn-metadata-agent-rs")]
struct Cli {
    #[arg(long, env = "NEUTRON_CONFIG", default_value = "/etc/neutron/neutron.conf")]
    config: PathBuf,
    #[arg(
        long,
        env = "NEUTRON_METADATA_CONFIG",
        default_value = "/etc/neutron/neutron_ovn_metadata_agent.ini"
    )]
    metadata_config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).json().init();

    let cli = Cli::parse();
    let cfg = NeutronConfig::load_files(&cli.config, Some(&cli.metadata_config))?;
    let meta = &cfg.metadata_agent;

    let shared_secret = meta
        .metadata_proxy_shared_secret
        .clone()
        .filter(|s| !s.is_empty())
        .context("metadata_proxy_shared_secret must be configured")?;

    if meta.nova_metadata_host.trim().is_empty() {
        anyhow::bail!("nova_metadata_host must be configured");
    }

    let socket_path = Path::new(&meta.metadata_proxy_socket);
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create socket dir {}", parent.display()))?;
    }
    if socket_path.exists() {
        std::fs::remove_file(socket_path)
            .with_context(|| format!("failed to remove stale socket {}", socket_path.display()))?;
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("failed to bind Unix socket {}", socket_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o666));
    }

    let lookup = Arc::new(OvnSbPortLookup::new(cfg.ovn_sb_connections.clone()));
    let forwarder = Arc::new(
        ReqwestMetadataForwarder::new(meta)
            .context("failed to initialize upstream metadata HTTP client")?,
    );

    info!(
        socket = %socket_path.display(),
        nova_metadata_host = %meta.nova_metadata_host,
        nova_metadata_port = meta.nova_metadata_port,
        protocol = %meta.nova_metadata_protocol,
        "Starting neutron-ovn-metadata-agent-rs"
    );

    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        info!("Received shutdown signal; stopping neutron-ovn-metadata-agent-rs");
        let _ = tx.send(true);
    });

    loop {
        tokio::select! {
            _ = rx.changed() => {
                if *rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let secret = shared_secret.clone();
                        let l = Arc::clone(&lookup);
                        let f = Arc::clone(&forwarder);
                        tokio::spawn(async move {
                            handle_unix_connection(stream, &secret, l.as_ref(), f.as_ref()).await;
                        });
                    }
                    Err(e) => {
                        error!(error = %e, "Unix socket accept failed");
                    }
                }
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        let mut sigint =
            signal(SignalKind::interrupt()).expect("failed to install SIGINT handler");
        tokio::select! {
            _ = sigterm.recv() => {}
            _ = sigint.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
