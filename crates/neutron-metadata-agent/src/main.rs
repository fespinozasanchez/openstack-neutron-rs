//! Standalone `neutron-ovn-metadata-agent-rs` daemon serving the OVN metadata
//! Unix domain socket proxy (raw-byte responses, HMAC-SHA256 signing) AND
//! optional dynamic `ovnmeta-<net_id>` datapath + HAProxy sidecar reconciler
//! via pure-Rust OVSDB + Podman Libpod v4 REST API.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use neutron_config::NeutronConfig;
use neutron_metadata_agent::{
    OvnSbPortLookup, PodmanSidecarManager, ReqwestMetadataForwarder, SystemDatapathExecutor,
    compute_desired_networks, handle_unix_connection, reconcile_once,
};
use neutron_ovn::OVN_SB_DB;
use neutron_ovn::ovsdb::OvsdbClient;
use tokio::net::UnixListener;
use tokio::sync::watch;
use tracing::{error, info, warn};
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
    /// Enable dynamic `ovnmeta-<net_id>` netns + HAProxy sidecar reconciliation.
    #[arg(long, env = "NEUTRON_METADATA_RECONCILE", default_value_t = false)]
    reconcile: bool,
    /// Reconciliation interval in seconds.
    #[arg(long, env = "NEUTRON_METADATA_SYNC_INTERVAL", default_value_t = 15)]
    sync_interval_secs: u64,
    /// Host path of the shared metadata socket directory (mounted into HAProxy sidecars).
    #[arg(long, env = "NEUTRON_METADATA_SOCKET_HOST_DIR")]
    socket_host_dir: Option<String>,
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
        reconcile = cli.reconcile,
        "Starting neutron-ovn-metadata-agent-rs"
    );

    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        info!("Received shutdown signal; stopping neutron-ovn-metadata-agent-rs");
        let _ = tx.send(true);
    });

    if cli.reconcile {
        let haproxy_image = meta
            .haproxy_image
            .clone()
            .filter(|s| !s.trim().is_empty())
            .context("NEUTRON_HAPROXY_IMAGE must be set when --reconcile is enabled")?;
        let socket_dir = socket_path
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| meta.state_path.clone());
        let host_dir = cli.socket_host_dir.clone().unwrap_or_else(|| socket_dir.clone());
        let config_dir = PathBuf::from(&socket_dir).join("ovn-metadata-proxy");
        let pid_dir = PathBuf::from(&socket_dir).join("external/pids");

        let ovs_client = OvsdbClient::new(vec![meta.ovsdb_connection.clone()]);
        let sb_client = OvsdbClient::new(cfg.ovn_sb_connections.clone());
        let executor = SystemDatapathExecutor::new(
            meta.ovsdb_connection.clone(),
            meta.ovn_bridge.clone(),
        );
        let sidecars = PodmanSidecarManager::new(
            meta.podman_socket.clone(),
            haproxy_image,
            host_dir,
            socket_dir,
        );
        let metadata_socket = meta.metadata_proxy_socket.clone();
        let nbthread = meta.metadata_workers;
        let interval = Duration::from_secs(cli.sync_interval_secs.max(5));
        let mut rec_rx = rx.clone();

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                tokio::select! {
                    _ = rec_rx.changed() => {
                        if *rec_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let system_id = match ovs_client.get_local_system_id().await {
                            Ok(Some(id)) => id,
                            Ok(None) => {
                                warn!("Local OVS external_ids:system-id not set; skipping metadata reconcile");
                                continue;
                            }
                            Err(e) => {
                                error!(error = %e, "Failed reading local OVS system-id");
                                continue;
                            }
                        };
                        let chassis_rows = match sb_client.list_sb_chassis(OVN_SB_DB).await {
                            Ok(r) => r,
                            Err(e) => {
                                error!(error = %e, "Failed listing OVN SB chassis");
                                continue;
                            }
                        };
                        let Some(chassis_uuid) = find_chassis_uuid(&chassis_rows, &system_id) else {
                            warn!(system_id = %system_id, "Own chassis UUID not found in OVN SB");
                            continue;
                        };
                        let bindings = match sb_client.list_sb_port_bindings(OVN_SB_DB).await {
                            Ok(b) => b,
                            Err(e) => {
                                error!(error = %e, "Failed listing OVN SB Port_Binding");
                                continue;
                            }
                        };
                        let desired = compute_desired_networks(&chassis_uuid, &bindings);
                        match reconcile_once(
                            &desired,
                            &config_dir,
                            &pid_dir,
                            &metadata_socket,
                            nbthread,
                            &executor,
                            &sidecars,
                        ).await {
                            Ok(rep) => {
                                if rep.provisioned > 0 || rep.torn_down > 0 {
                                    info!(
                                        provisioned = rep.provisioned,
                                        torn_down = rep.torn_down,
                                        "Metadata datapath reconcile applied changes"
                                    );
                                }
                            }
                            Err(e) => {
                                error!(error = %e, "Metadata datapath reconcile failed");
                            }
                        }
                    }
                }
            }
        });
    }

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

fn find_chassis_uuid(rows: &[serde_json::Value], system_id: &str) -> Option<String> {
    for r in rows {
        if r.get("name").and_then(|v| v.as_str()) == Some(system_id) {
            if let Some(uuid) = r
                .get("_uuid")
                .and_then(|u| u.as_array())
                .and_then(|a| a.get(1))
                .and_then(|v| v.as_str())
            {
                return Some(uuid.to_string());
            }
        }
    }
    None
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
