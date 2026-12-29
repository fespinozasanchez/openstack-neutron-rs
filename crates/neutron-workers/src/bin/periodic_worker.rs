use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use neutron_config::NeutronConfig;
use neutron_db::NeutronStore;
use neutron_workers::periodic::{StorePeriodicBackend, run_periodic_cycle};
use neutron_workers::signals::spawn_shutdown_watcher;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "neutron-periodic-worker-rs")]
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

    let store = Arc::new(
        NeutronStore::connect(&cfg.database_url, cfg.database_ssl_ca.as_deref())
            .await
            .context("failed to connect to Neutron MariaDB")?,
    );
    store.health_check().await.context("DB healthcheck failed")?;

    let backend = StorePeriodicBackend::new(store);

    info!(
        host = %cfg.resolved_host(),
        periodic_interval_secs = cfg.periodic_interval,
        agent_down_time_secs = cfg.agent_down_time,
        "Starting neutron-periodic-worker-rs"
    );

    let mut shutdown_rx = spawn_shutdown_watcher("neutron-periodic-worker-rs");
    let mut tick = tokio::time::interval(Duration::from_secs(cfg.periodic_interval.max(1)));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = tick.tick() => {
                match run_periodic_cycle(&backend, cfg.agent_down_time).await {
                    Ok(report) => {
                        info!(
                            stale_agents = report.stale_agents_count,
                            expired_reservations_removed = report.expired_reservations_removed,
                            routers_checked = report.routers_checked,
                            floatingips_checked = report.floatingips_checked,
                            "Neutron periodic cycle complete"
                        );
                    }
                    Err(e) => {
                        error!(error = %e, "Neutron periodic cycle failed");
                    }
                }
            }
        }
    }

    Ok(())
}
