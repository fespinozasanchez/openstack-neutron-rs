//! OVN metadata datapath planner and reconciler (`ovnmeta-<network_id>` netns,
//! veth pair, pure-Rust OVSDB `br-int` attachment, HAProxy config, and sidecar).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use async_trait::async_trait;
use neutron_ovn::ovsdb::{OvsdbClient, extract_ovsdb_strings, ovsdb_map, ovsdb_map_get, ovsdb_set};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::process::Command;
use tracing::{info, warn};

use crate::haproxy::{is_safe_network_id, namespace_name, render_haproxy_config_with_mode};
use crate::podman::{PodmanError, SidecarManager, SidecarStatus};

pub const METADATA_LINK_LOCAL_CIDR: &str = "169.254.169.254/32";

#[derive(Debug, Error)]
pub enum DatapathError {
    #[error("invalid network id: {0}")]
    InvalidNetworkId(String),
    #[error("command failed ({cmd}): {stderr}")]
    Command { cmd: String, stderr: String },
    #[error("OVSDB error: {0}")]
    Ovsdb(String),
    #[error("sidecar error: {0}")]
    Sidecar(#[from] PodmanError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredNetwork {
    pub network_id: String,
    pub localport_name: String,
    pub mac: String,
    pub cidrs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcilePlan {
    pub to_provision: Vec<DesiredNetwork>,
    pub to_teardown: Vec<String>,
}

/// Deterministic Linux veth pair names (<= 15 chars, matching Kolla/Neutron).
pub fn veth_pair_names(network_id: &str) -> (String, String) {
    let prefix: String = network_id.chars().take(8).collect();
    (format!("tap{prefix}-30"), format!("tap{prefix}-31"))
}

/// Extracts all networks that have at least one VM port (`type == ""`) bound to
/// `chassis_uuid` and a corresponding `type == "localport"` metadata port.
pub fn compute_desired_networks(
    chassis_uuid: &str,
    bindings: &[Value],
) -> Vec<DesiredNetwork> {
    let mut active_nets: BTreeSet<String> = BTreeSet::new();
    let mut localports: BTreeMap<String, (String, String, Vec<String>)> = BTreeMap::new();

    for b in bindings {
        let ptype = b.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let Some(ext) = b.get("external_ids") else {
            continue;
        };
        let net_id = ovsdb_map_get(ext, "neutron:network_name")
            .and_then(|n| n.strip_prefix("neutron-"))
            .or_else(|| ovsdb_map_get(ext, "neutron:network_id"));
        let Some(net_id) = net_id.filter(|s| is_safe_network_id(s)) else {
            continue;
        };

        if ptype.is_empty() {
            let bound_chassis = b
                .get("chassis")
                .and_then(|c| c.as_array())
                .and_then(|a| a.get(1))
                .and_then(|v| v.as_str())
                .or_else(|| b.get("chassis").and_then(|c| c.as_str()));
            if bound_chassis == Some(chassis_uuid) {
                active_nets.insert(net_id.to_string());
            }
        } else if ptype == "localport" {
            let Some(lp_name) = b.get("logical_port").and_then(|v| v.as_str()) else {
                continue;
            };
            let mac_entries = b
                .get("mac")
                .map(extract_ovsdb_strings)
                .unwrap_or_default();
            let mac = mac_entries
                .first()
                .and_then(|e| e.split_whitespace().next())
                .unwrap_or("")
                .to_string();
            let cidrs: Vec<String> = ovsdb_map_get(ext, "neutron:cidrs")
                .map(|raw| {
                    raw.split_whitespace()
                        .filter(|s| s.contains('/'))
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if !mac.is_empty() {
                localports.insert(net_id.to_string(), (lp_name.to_string(), mac, cidrs));
            }
        }
    }

    active_nets
        .into_iter()
        .filter_map(|net_id| {
            let (localport_name, mac, cidrs) = localports.remove(&net_id)?;
            Some(DesiredNetwork {
                network_id: net_id,
                localport_name,
                mac,
                cidrs,
            })
        })
        .collect()
}

pub fn compute_reconcile_plan(
    desired: &[DesiredNetwork],
    existing_sidecars: &BTreeSet<String>,
) -> ReconcilePlan {
    let desired_ids: BTreeSet<&str> = desired.iter().map(|d| d.network_id.as_str()).collect();
    let to_provision: Vec<DesiredNetwork> = desired
        .iter()
        .filter(|d| !existing_sidecars.contains(&d.network_id))
        .cloned()
        .collect();
    let to_teardown: Vec<String> = existing_sidecars
        .iter()
        .filter(|id| !desired_ids.contains(id.as_str()))
        .cloned()
        .collect();
    ReconcilePlan {
        to_provision,
        to_teardown,
    }
}

/// Returns network IDs of stopped/exited sidecar containers whose networks
/// are no longer desired (and have no running sidecar) so they can be reaped
/// cleanly without ever touching active/desired networks.
pub fn compute_stopped_stale_sidecars(
    desired: &[DesiredNetwork],
    existing_sidecars: &[SidecarStatus],
) -> Vec<String> {
    let desired_ids: BTreeSet<&str> = desired.iter().map(|d| d.network_id.as_str()).collect();
    let running_ids: BTreeSet<&str> = existing_sidecars
        .iter()
        .filter(|s| s.running)
        .map(|s| s.network_id.as_str())
        .collect();
    let mut stale: BTreeSet<String> = BTreeSet::new();
    for s in existing_sidecars {
        if !s.running
            && !desired_ids.contains(s.network_id.as_str())
            && !running_ids.contains(s.network_id.as_str())
        {
            stale.insert(s.network_id.clone());
        }
    }
    stale.into_iter().collect()
}

/// Builds the pure-Rust RFC 7047 OVSDB transaction attaching `host_veth` to
/// `bridge` with `external_ids:iface-id=<localport_name>` (zero `ovs-vsctl` needed).
pub fn build_ovs_attach_ops(bridge: &str, host_veth: &str, localport_name: &str) -> Vec<Value> {
    vec![
        json!({
            "op": "insert",
            "table": "Interface",
            "uuid-name": "new_iface",
            "row": {
                "name": host_veth,
                "external_ids": ovsdb_map(&[("iface-id", localport_name)])
            }
        }),
        json!({
            "op": "insert",
            "table": "Port",
            "uuid-name": "new_port",
            "row": {
                "name": host_veth,
                "interfaces": ["named-uuid", "new_iface"]
            }
        }),
        json!({
            "op": "mutate",
            "table": "Bridge",
            "where": [["name", "==", bridge]],
            "mutations": [["ports", "insert", ovsdb_set(vec![json!(["named-uuid", "new_port"])])]]
        }),
    ]
}

#[async_trait]
pub trait DatapathExecutor: Send + Sync {
    async fn provision_netns_and_ovs(&self, net: &DesiredNetwork) -> Result<(), DatapathError>;
    async fn teardown_netns_and_ovs(&self, network_id: &str) -> Result<(), DatapathError>;
}

pub struct SystemDatapathExecutor {
    ovs_client: OvsdbClient,
    bridge: String,
}

impl SystemDatapathExecutor {
    pub fn new(ovsdb_connection: String, bridge: String) -> Self {
        Self {
            ovs_client: OvsdbClient::new(vec![ovsdb_connection]),
            bridge,
        }
    }

    async fn run_ip(args: &[&str]) -> Result<(), DatapathError> {
        let out = Command::new("ip").args(args).output().await?;
        if !out.status.success() {
            return Err(DatapathError::Command {
                cmd: format!("ip {}", args.join(" ")),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        Ok(())
    }

    async fn port_exists_on_ovs(&self, port_name: &str) -> Result<bool, DatapathError> {
        let rows = self
            .ovs_client
            .select(
                "Open_vSwitch",
                "Port",
                vec![json!(["name", "==", port_name])],
                Some(vec!["_uuid"]),
            )
            .await
            .map_err(|e| DatapathError::Ovsdb(e.to_string()))?;
        Ok(!rows.is_empty())
    }
}

#[async_trait]
impl DatapathExecutor for SystemDatapathExecutor {
    async fn provision_netns_and_ovs(&self, net: &DesiredNetwork) -> Result<(), DatapathError> {
        if !is_safe_network_id(&net.network_id) {
            return Err(DatapathError::InvalidNetworkId(net.network_id.clone()));
        }
        let ns = namespace_name(&net.network_id);
        let (host_veth, ns_veth) = veth_pair_names(&net.network_id);

        let ns_path = format!("/run/netns/{ns}");
        let ns_valid = Command::new("ip")
            .args(["netns", "exec", &ns, "true"])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ns_valid {
            // Heal stale/unmounted zero-mode placeholder files left behind by prior crashes.
            let _ = Self::run_ip(&["netns", "del", &ns]).await;
            let _ = std::fs::remove_file(&ns_path);
            Self::run_ip(&["netns", "add", &ns]).await?;
        }
        Self::run_ip(&["netns", "exec", &ns, "ip", "link", "set", "lo", "up"]).await?;

        // Create veth pair if host interface is absent.
        let link_check = Command::new("ip")
            .args(["link", "show", &host_veth])
            .output()
            .await?;
        if !link_check.status.success() {
            Self::run_ip(&[
                "link", "add", &host_veth, "type", "veth", "peer", "name", &ns_veth,
            ])
            .await?;
            Self::run_ip(&["link", "set", &ns_veth, "netns", &ns]).await?;
        }

        Self::run_ip(&["link", "set", &host_veth, "up"]).await?;
        Self::run_ip(&[
            "netns", "exec", &ns, "ip", "link", "set", &ns_veth, "address", &net.mac,
        ])
        .await?;
        Self::run_ip(&["netns", "exec", &ns, "ip", "link", "set", &ns_veth, "up"]).await?;

        let _ = Self::run_ip(&[
            "netns", "exec", &ns, "ip", "addr", "replace", METADATA_LINK_LOCAL_CIDR, "dev", &ns_veth,
        ])
        .await;
        for cidr in &net.cidrs {
            let _ = Self::run_ip(&[
                "netns", "exec", &ns, "ip", "addr", "replace", cidr, "dev", &ns_veth,
            ])
            .await;
        }

        if !self.port_exists_on_ovs(&host_veth).await? {
            let ops = build_ovs_attach_ops(&self.bridge, &host_veth, &net.localport_name);
            self.ovs_client
                .transact("Open_vSwitch", ops)
                .await
                .map_err(|e| DatapathError::Ovsdb(e.to_string()))?;
        }

        Ok(())
    }

    async fn teardown_netns_and_ovs(&self, network_id: &str) -> Result<(), DatapathError> {
        if !is_safe_network_id(network_id) {
            return Err(DatapathError::InvalidNetworkId(network_id.to_string()));
        }
        let ns = namespace_name(network_id);
        let (host_veth, _) = veth_pair_names(network_id);

        let port_rows = self
            .ovs_client
            .select(
                "Open_vSwitch",
                "Port",
                vec![json!(["name", "==", host_veth])],
                Some(vec!["_uuid"]),
            )
            .await
            .map_err(|e| DatapathError::Ovsdb(e.to_string()))?;
        if let Some(port_uuid) = port_rows.first().and_then(|r| r.get("_uuid")) {
            let ops = vec![json!({
                "op": "mutate",
                "table": "Bridge",
                "where": [["name", "==", self.bridge]],
                "mutations": [["ports", "delete", ovsdb_set(vec![port_uuid.clone()])]]
            })];
            self.ovs_client
                .transact("Open_vSwitch", ops)
                .await
                .map_err(|e| DatapathError::Ovsdb(e.to_string()))?;
        }

        let _ = Self::run_ip(&["link", "del", &host_veth]).await;
        let _ = Self::run_ip(&["netns", "del", &ns]).await;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub provisioned: usize,
    pub torn_down: usize,
    pub reaped_stopped: usize,
}

/// Runs one full idempotent metadata datapath + HAProxy sidecar reconciliation pass.
pub async fn reconcile_once(
    desired: &[DesiredNetwork],
    config_dir: &Path,
    pid_dir: &Path,
    metadata_proxy_socket: &str,
    nbthread: usize,
    executor: &dyn DatapathExecutor,
    sidecars: &dyn SidecarManager,
) -> Result<ReconcileReport, DatapathError> {
    let existing_list = sidecars.list_sidecars().await?;
    let running_ids: BTreeSet<String> = existing_list
        .iter()
        .filter(|s| s.running)
        .map(|s| s.network_id.clone())
        .collect();
    let plan = compute_reconcile_plan(desired, &running_ids);
    let stopped_stale = compute_stopped_stale_sidecars(desired, &existing_list);

    std::fs::create_dir_all(config_dir)?;
    std::fs::create_dir_all(pid_dir)?;

    let mut report = ReconcileReport::default();

    for net in &plan.to_provision {
        let Some(rendered) = render_haproxy_config_with_mode(
            &net.network_id,
            metadata_proxy_socket,
            &pid_dir.to_string_lossy(),
            nbthread,
            false,
        ) else {
            warn!(network_id = %net.network_id, "Refused to render unsafe HAProxy config");
            continue;
        };

        executor.provision_netns_and_ovs(net).await?;

        let cfg_path = config_dir.join(format!("{}.conf", net.network_id));
        let tmp_path = config_dir.join(format!(".{}.conf.tmp", net.network_id));
        std::fs::write(&tmp_path, rendered.as_bytes())?;
        std::fs::rename(&tmp_path, &cfg_path)?;

        sidecars
            .ensure_running(&net.network_id, &cfg_path.to_string_lossy())
            .await?;
        info!(network_id = %net.network_id, "Provisioned OVN metadata datapath and HAProxy sidecar");
        report.provisioned += 1;
    }

    for net_id in &plan.to_teardown {
        sidecars.remove_sidecar(net_id).await?;
        executor.teardown_netns_and_ovs(net_id).await?;
        let cfg_path = config_dir.join(format!("{net_id}.conf"));
        let _ = std::fs::remove_file(cfg_path);
        info!(network_id = %net_id, "Tore down unused OVN metadata datapath and HAProxy sidecar");
        report.torn_down += 1;
    }

    for net_id in &stopped_stale {
        if !is_safe_network_id(net_id) {
            warn!(network_id = %net_id, "Refused to reap stopped sidecar with unsafe network_id");
            continue;
        }
        sidecars.remove_sidecar(net_id).await?;
        executor.teardown_netns_and_ovs(net_id).await?;
        let cfg_path = config_dir.join(format!("{net_id}.conf"));
        let _ = std::fs::remove_file(cfg_path);
        info!(network_id = %net_id, "Reaped stopped stale OVN metadata sidecar");
        report.torn_down += 1;
        report.reaped_stopped += 1;
    }

    Ok(report)
}
