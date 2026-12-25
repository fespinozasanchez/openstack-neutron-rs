use anyhow::Result;
use clap::{Parser, Subcommand};
use neutron_config::NeutronConfig;
use neutron_db::NeutronStore;
use neutron_ovn::ovsdb::OvsdbTlsConfig;
use neutron_ovn::{LiveOvnClient, OvnBackend};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "neutron-rs-manage", about = "Administration CLI for neutron-rs")]
struct Cli {
    #[arg(long, env = "NEUTRON_CONFIG_FILE")]
    config: Option<PathBuf>,

    #[arg(long, env = "NEUTRON_ML2_CONFIG_FILE")]
    ml2_config: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Verify MariaDB connectivity and schema visibility
    DbCheck,
    /// Verify OVN Northbound & Southbound OVSDB connectivity
    OvnCheck,
    /// Run full diagnostic check (config + DB + OVN)
    Doctor,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg = if let Some(ref conf) = cli.config {
        NeutronConfig::load_files(conf, cli.ml2_config.as_ref())?
    } else {
        let mut c = NeutronConfig::default();
        c.apply_env_overrides();
        c
    };

    match cli.cmd {
        Cmd::DbCheck => {
            let db = NeutronStore::connect(&cfg.database_url, cfg.database_ssl_ca.as_deref()).await?;
            let nets = db.list_networks().await?;
            println!("DB OK: {} networks visible", nets.len());
        }
        Cmd::OvnCheck => {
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
            let ovn = LiveOvnClient::with_tls(
                cfg.ovn_nb_connections.clone(),
                cfg.ovn_sb_connections.clone(),
                nb_tls,
                sb_tls,
            )
            .with_agent_down_time(cfg.agent_down_time);
            let agents = ovn.list_sb_agents().await?;
            println!("OVN SB OK: {} agents discovered", agents.len());
        }
        Cmd::Doctor => {
            let tls = cfg.tls_cert_file.is_some() && cfg.tls_key_file.is_some();
            println!("Config loaded: bind={} core_plugin={} tls={}", cfg.bind_addr, cfg.core_plugin, tls);
            if !cfg.database_url.is_empty() {
                let db = NeutronStore::connect(&cfg.database_url, cfg.database_ssl_ca.as_deref()).await?;
                let nets = db.list_networks().await?;
                println!("MariaDB OK: {} networks", nets.len());
            }
            if !cfg.ovn_nb_connections.is_empty() {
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
                let ovn = LiveOvnClient::with_tls(
                    cfg.ovn_nb_connections.clone(),
                    cfg.ovn_sb_connections.clone(),
                    nb_tls,
                    sb_tls,
                )
                .with_agent_down_time(cfg.agent_down_time);
                let agents = ovn.list_sb_agents().await?;
                println!("OVN OK: {} SB agents", agents.len());
            }
        }
    }
    Ok(())
}
