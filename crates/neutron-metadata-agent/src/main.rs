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
use neutron_ovn::ovsdb::{OvsdbClient, OvsdbTlsConfig};
use sha2::{Digest, Sha256};
use tokio::net::UnixListener;
use tokio::sync::watch;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "neutron-ovn-metadata-agent-rs")]
struct Cli {
    #[arg(long, alias = "config-file", env = "NEUTRON_CONFIG")]
    config: Vec<PathBuf>,
    #[arg(long, env = "NEUTRON_METADATA_CONFIG")]
    metadata_config: Option<PathBuf>,
    /// Enable dynamic `ovnmeta-<net_id>` netns + HAProxy sidecar reconciliation.
    #[arg(long, env = "NEUTRON_METADATA_RECONCILE", default_value_t = false)]
    reconcile: bool,
    /// Reconciliation interval in seconds (overrides config file when set).
    #[arg(long, env = "NEUTRON_METADATA_SYNC_INTERVAL")]
    sync_interval_secs: Option<u64>,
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
    let mut paths = if cli.config.is_empty() {
        vec![PathBuf::from("/etc/neutron/neutron.conf")]
    } else {
        cli.config
    };
    if let Some(m) = cli.metadata_config {
        paths.push(m);
    } else if paths.len() == 1 {
        let def_meta = Path::new("/etc/neutron/neutron_ovn_metadata_agent.ini");
        if def_meta.exists() {
            paths.push(def_meta.to_path_buf());
        }
    }
    let cfg = NeutronConfig::load_many(&paths)?;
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
        // Exact 1:1 with `neutron/agent/metadata/proxy_base.py:MODE_MAP` & `_get_socket_mode()`:
        // default `deduce` resolves to USER_MODE (0o644) when metadata_proxy_user is unset/root.
        // Set `metadata_proxy_socket_mode = all` (0o666) or `group` (0o664) in INI when HAProxy
        // sidecars run as a different unprivileged user.
        let mode = meta.metadata_proxy_socket_mode.unwrap_or(0o644);
        if let Err(e) = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(mode)) {
            warn!(socket = %socket_path.display(), mode = format_args!("{mode:#o}"), error = %e, "Failed setting metadata socket permissions");
        }
    }

    let sb_tls = OvsdbTlsConfig::from_opts(
        cfg.ovn_sb_private_key.clone(),
        cfg.ovn_sb_certificate.clone(),
        cfg.ovn_sb_ca_cert.clone(),
    );
    let lookup = Arc::new(OvnSbPortLookup::with_tls(
        cfg.ovn_sb_connections.clone(),
        sb_tls.clone(),
    ));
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

    let ovs_client = OvsdbClient::new(vec![meta.ovsdb_connection.clone()]);
    let sb_client = OvsdbClient::with_tls(cfg.ovn_sb_connections.clone(), sb_tls);

    // Best-effort initial Chassis_Private registration (non-clobbering), matching
    // upstream neutron/agent/ovn/metadata/agent.py:483-489.
    register_metadata_agent_once(&ovs_client, &sb_client).await;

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
        let sync_interval_secs = cli
            .sync_interval_secs
            .unwrap_or(meta.sync_interval_secs)
            .max(1);
        let interval = Duration::from_secs(sync_interval_secs);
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
                        let meta_id = derive_metadata_agent_id(&chassis_uuid);
                        if let Err(e) = sb_client
                            .ensure_chassis_private_external_id(
                                OVN_SB_DB,
                                &system_id,
                                "neutron:ovn-metadata-id",
                                &meta_id,
                            )
                            .await
                        {
                            warn!(system_id = %system_id, error = %e, "Failed ensuring Chassis_Private neutron:ovn-metadata-id");
                        }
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
                                        reaped_stopped = rep.reaped_stopped,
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

/// Derives a deterministic UUID string for `neutron:ovn-metadata-id` from the chassis UUID.
fn derive_metadata_agent_id(chassis_uuid: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(chassis_uuid.as_bytes());
    hasher.update(b":metadata_agent");
    let digest = hasher.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version (5) and variant (10xx) bits for clean UUID formatting.
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

async fn register_metadata_agent_once(ovs_client: &OvsdbClient, sb_client: &OvsdbClient) {
    if !sb_client.is_configured() {
        return;
    }
    let system_id = match ovs_client.get_local_system_id().await {
        Ok(Some(id)) => id,
        Ok(None) => {
            warn!("Local OVS external_ids:system-id not set; skipping initial metadata agent registration");
            return;
        }
        Err(e) => {
            warn!(error = %e, "Failed reading local OVS system-id for metadata agent registration");
            return;
        }
    };
    let chassis_rows = match sb_client.list_sb_chassis(OVN_SB_DB).await {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "Failed listing OVN SB chassis for metadata agent registration");
            return;
        }
    };
    let Some(chassis_uuid) = find_chassis_uuid(&chassis_rows, &system_id) else {
        warn!(system_id = %system_id, "Own chassis UUID not found in OVN SB during startup");
        return;
    };
    let meta_id = derive_metadata_agent_id(&chassis_uuid);
    match sb_client
        .ensure_chassis_private_external_id(
            OVN_SB_DB,
            &system_id,
            "neutron:ovn-metadata-id",
            &meta_id,
        )
        .await
    {
        Ok(Some(id)) => {
            info!(system_id = %system_id, metadata_id = %id, "Registered OVN metadata agent in Chassis_Private");
        }
        Ok(None) => {
            warn!(system_id = %system_id, "Chassis_Private row not found for metadata agent registration");
        }
        Err(e) => {
            warn!(system_id = %system_id, error = %e, "Failed registering OVN metadata agent in Chassis_Private");
        }
    }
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
