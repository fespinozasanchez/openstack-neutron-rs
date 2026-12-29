use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use neutron_config::NeutronConfig;
use neutron_db::NeutronStore;
use neutron_ovn::ovsdb::OvsdbTlsConfig;
use neutron_workers::maintenance::{
    HASH_RING_GROUP_NAME, LiveMaintenanceBackend, OvnMaintenanceWorker, run_maintenance_cycle,
};
use neutron_workers::signals::spawn_shutdown_watcher;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(name = "neutron-ovn-maintenance-worker-rs")]
struct Cli {
    #[arg(long, alias = "config-file", env = "NEUTRON_CONFIG")]
    config: Vec<PathBuf>,
    #[arg(long, env = "NEUTRON_ML2_CONFIG")]
    ml2_config: Option<PathBuf>,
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
    if let Some(m) = cli.ml2_config {
        paths.push(m);
    } else if paths.len() == 1 {
        for cand in [
            "/etc/neutron/plugins/ml2/ml2_conf.ini",
            "/etc/neutron/ml2_conf.ini",
        ] {
            if std::path::Path::new(cand).exists() {
                paths.push(PathBuf::from(cand));
                break;
            }
        }
    }
    let cfg = NeutronConfig::load_many(&paths)?;
    let host = cfg.resolved_host();
    let node_uuid = Uuid::new_v4().to_string();

    let store = Arc::new(
        NeutronStore::connect(&cfg.database_url, cfg.database_ssl_ca.as_deref())
            .await
            .context("failed to connect to Neutron MariaDB")?,
    );
    store.health_check().await.context("DB healthcheck failed")?;

    let nb_tls = OvsdbTlsConfig::from_opts(
        cfg.ovn_nb_private_key.clone(),
        cfg.ovn_nb_certificate.clone(),
        cfg.ovn_nb_ca_cert.clone(),
    );
    let sb_tls = OvsdbTlsConfig::from_opts(
        cfg.ovn_sb_private_key.clone(),
        cfg.ovn_sb_certificate.clone(),
        cfg.ovn_sb_ca_cert.clone(),
    );
    let backend = Arc::new(LiveMaintenanceBackend::with_tls(
        Arc::clone(&store),
        cfg.ovn_nb_connections.clone(),
        cfg.ovn_sb_connections.clone(),
        nb_tls,
        sb_tls,
    ));

    let worker = OvnMaintenanceWorker {
        node_uuid: node_uuid.clone(),
        hostname: host.clone(),
        store: Arc::clone(&store),
        backend: Arc::clone(&backend) as _,
        touch_interval_secs: cfg.hash_ring_touch_interval,
        maintenance_interval_secs: cfg.ovn_maintenance_interval,
        cache_timeout_secs: cfg.hash_ring_cache_timeout,
        reconcile: cfg.ovn_maintenance_reconcile,
    };

    store
        .register_hash_ring_node(&node_uuid, HASH_RING_GROUP_NAME, &host)
        .await
        .context("failed to register node in ovn_hash_ring")?;

    info!(
        host = %host,
        node_uuid = %node_uuid,
        touch_interval_secs = worker.touch_interval_secs,
        maintenance_interval_secs = worker.maintenance_interval_secs,
        reconcile = worker.reconcile,
        "Starting neutron-ovn-maintenance-worker-rs"
    );

    let mut shutdown_rx = spawn_shutdown_watcher("neutron-ovn-maintenance-worker-rs");
    let mut touch_tick = tokio::time::interval(Duration::from_secs(worker.touch_interval_secs));
    let mut maint_tick =
        tokio::time::interval(Duration::from_secs(worker.maintenance_interval_secs));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = touch_tick.tick() => {
                if let Err(e) = worker.touch_once().await {
                    error!(error = %e, "HashRingHealthCheck touch failed");
                }
            }
            _ = maint_tick.tick() => {
                match run_maintenance_cycle(
                    worker.backend.as_ref(),
                    worker.reconcile,
                    worker.cache_timeout_secs,
                ).await {
                    Ok(report) => {
                        info!(
                            missing_switches = report.missing_switches.len(),
                            missing_ports = report.missing_ports.len(),
                            missing_routers = report.missing_routers.len(),
                            shm_updated = report.segment_host_mappings_updated,
                            port_status_updated = report.port_statuses_updated,
                            qos_repaired = report.qos_ports_repaired,
                            trunk_repaired = report.trunk_subports_repaired,
                            pf_repaired = report.port_forwardings_repaired,
                            stale_hash_ring_removed = report.stale_hash_ring_removed,
                            "OVN maintenance cycle complete"
                        );
                    }
                    Err(e) => {
                        error!(error = %e, "OVN maintenance cycle failed");
                    }
                }
            }
        }
    }

    let _ = store.remove_hash_ring_node(&node_uuid).await;
    Ok(())
}
