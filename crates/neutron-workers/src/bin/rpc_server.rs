use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use neutron_config::NeutronConfig;
use neutron_db::NeutronStore;
use neutron_rpc::{NeutronRpcServer, RpcServerConfig};
use neutron_workers::signals::spawn_shutdown_watcher;
use neutron_workers::{Ml2RpcDispatcher, StoreRpcBackend, build_neutron_rpc_bindings};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "neutron-rpc-server-rs")]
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
    let transport_url = cfg
        .transport_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .context("[DEFAULT] transport_url must be configured for neutron-rpc-server-rs")?;
    let host = cfg.resolved_host();

    let store = Arc::new(
        NeutronStore::connect(&cfg.database_url, cfg.database_ssl_ca.as_deref())
            .await
            .context("failed to connect to Neutron MariaDB")?,
    );
    store.health_check().await.context("DB healthcheck failed")?;

    let bindings = build_neutron_rpc_bindings(&cfg.control_exchange, &host);
    let dispatcher = Arc::new(Ml2RpcDispatcher::new(Arc::new(StoreRpcBackend::new(store))));
    let srv_cfg = RpcServerConfig {
        transport_url,
        exchange: cfg.control_exchange.clone(),
        bindings,
        quorum_queues: cfg.rabbit_quorum_queue,
        stream_fanout: cfg.rabbit_stream_fanout,
        qos_prefetch: cfg.rabbit_qos_prefetch_count,
        consumer_tag_prefix: format!("neutron-rpc-server-rs-{host}"),
    };

    info!(
        host = %host,
        exchange = %cfg.control_exchange,
        quorum = cfg.rabbit_quorum_queue,
        stream_fanout = cfg.rabbit_stream_fanout,
        "Starting neutron-rpc-server-rs"
    );

    let shutdown_rx = spawn_shutdown_watcher("neutron-rpc-server-rs");
    let server = NeutronRpcServer::new(srv_cfg, dispatcher);
    server.run(shutdown_rx).await.context("neutron-rpc-server-rs failed")?;
    Ok(())
}
