//! `neutron-ovn-maintenance-worker-rs` implementing:
//! - `HashRingHealthCheckPeriodics` (`touch_hash_ring_node`, stale cleanup)
//! - `DBInconsistenciesPeriodics` (Neutron MariaDB ↔ OVN NB/SB audit & safe reconcile)

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use neutron_db::NeutronStore;
use neutron_ovn::ovsdb::{OvsdbClient, OvsdbTlsConfig, ovsdb_map_get};
use neutron_ovn::{
    LiveOvnClient, OVN_NB_DB, OVN_SB_DB, OvnBackend, OvnPortQosSpec, OvnSubPortSpec,
    pf_value_to_ovn_spec, qos_rules_from_policy_json,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{info, warn};

pub const HASH_RING_GROUP_NAME: &str = "mechanism_driver";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceReport {
    pub missing_switches: Vec<String>,
    pub missing_ports: Vec<String>,
    pub missing_routers: Vec<String>,
    pub status_mismatches: Vec<(String, String, String)>, // (port_id, db_status, target_status)
    pub chassis_missing_segment_mappings: Vec<(String, String)>, // (segment_id, host)
    pub missing_qos_ports: Vec<String>,
    pub missing_trunk_subports: Vec<(String, String, i32)>, // (subport_id, parent_port_id, vlan_tag)
    pub missing_port_forwardings: Vec<String>, // pf_id missing expected OVN Load_Balancer
    pub segment_host_mappings_updated: usize,
    pub port_statuses_updated: usize,
    #[serde(default)]
    pub qos_ports_repaired: usize,
    #[serde(default)]
    pub trunk_subports_repaired: usize,
    #[serde(default)]
    pub port_forwardings_repaired: usize,
    pub stale_hash_ring_removed: u64,
}

#[derive(Debug, Clone, Default)]
pub struct MaintenanceSnapshot {
    pub db_network_ids: Vec<String>,
    pub db_ports: Vec<(String, String, String)>, // (id, network_id, status)
    pub db_routers: Vec<(String, String)>,        // (id, status)
    pub db_segments: Vec<(String, String, Option<String>)>, // (segment_id, network_id, physnet)
    pub db_segment_host_mappings: Vec<(String, String)>, // (segment_id, host)
    pub db_qos_ports: Vec<(String, String)>,      // (port_id, network_id)
    pub db_subports: Vec<(String, String, i32)>,  // (subport_id, parent_port_id, vlan_tag)
    pub db_port_forwardings: Vec<(String, String, String, i32, i32)>, // (pf_id, fip_id, proto, ext_start, ext_end)
    pub ovn_nb_switches: Vec<Value>,
    pub ovn_nb_ports: Vec<Value>,
    pub ovn_nb_routers: Vec<Value>,
    pub ovn_nb_qos_rows: Vec<Value>,
    pub ovn_nb_load_balancers: Vec<Value>,
    pub ovn_sb_chassis: Vec<Value>,
}

/// Pure reconciliation diff engine (easy to unit- and mutation-test).
pub fn compute_maintenance_diff(snap: &MaintenanceSnapshot) -> MaintenanceReport {
    let mut report = MaintenanceReport::default();

    let nb_switch_names: HashSet<String> = snap
        .ovn_nb_switches
        .iter()
        .filter_map(|r| r.get("name").and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    for net_id in &snap.db_network_ids {
        let expected = format!("neutron-{net_id}");
        if !nb_switch_names.contains(&expected) && !nb_switch_names.contains(net_id) {
            report.missing_switches.push(net_id.clone());
        }
    }

    let mut nb_port_up: HashMap<String, (bool, String)> = HashMap::new();
    for p in &snap.ovn_nb_ports {
        if let Some(name) = p.get("name").and_then(|v| v.as_str()) {
            let up = p.get("up").and_then(|v| v.as_bool()).unwrap_or(false);
            let ptype = p.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
            nb_port_up.insert(name.to_string(), (up, ptype));
        }
    }
    for (port_id, _net_id, db_status) in &snap.db_ports {
        match nb_port_up.get(port_id) {
            None => report.missing_ports.push(port_id.clone()),
            Some((is_up, ptype)) => {
                // Only reconcile standard VM/virtual ports; skip router/localport/localnet.
                if !matches!(ptype.as_str(), "" | "virtual") {
                    continue;
                }
                if matches!(db_status.as_str(), "ACTIVE" | "DOWN" | "BUILD") {
                    let target = if *is_up { "ACTIVE" } else { "DOWN" };
                    if db_status != target && !(db_status == "DOWN" && !*is_up) {
                        report
                            .status_mismatches
                            .push((port_id.clone(), db_status.clone(), target.to_string()));
                    }
                }
            }
        }
    }

    let nb_router_names: HashSet<String> = snap
        .ovn_nb_routers
        .iter()
        .filter_map(|r| r.get("name").and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    for (router_id, _status) in &snap.db_routers {
        let expected = format!("neutron-{router_id}");
        if !nb_router_names.contains(&expected) && !nb_router_names.contains(router_id) {
            report.missing_routers.push(router_id.clone());
        }
    }

    // Chassis <-> SegmentHostMapping parity (`ovn-bridge-mappings` -> physnet).
    // Match upstream `ovsdb_monitor.py` semantics: prefer non-empty `other_config`,
    // falling back to legacy `external_ids` only when `other_config` is absent or empty.
    let existing_shm: HashSet<(String, String)> = snap
        .db_segment_host_mappings
        .iter()
        .cloned()
        .collect();
    for ch in &snap.ovn_sb_chassis {
        let Some(hostname) = ch.get("hostname").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(mappings_str) = ch
            .get("other_config")
            .and_then(|oc| ovsdb_map_get(oc, "ovn-bridge-mappings"))
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                ch.get("external_ids")
                    .and_then(|ext| ovsdb_map_get(ext, "ovn-bridge-mappings"))
                    .filter(|s| !s.trim().is_empty())
            })
        else {
            continue;
        };
        let physnets: HashSet<&str> = mappings_str
            .split(',')
            .filter_map(|entry| entry.split(':').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        for (seg_id, _net_id, maybe_phys) in &snap.db_segments {
            if let Some(phys) = maybe_phys.as_deref() {
                if physnets.contains(phys) && !existing_shm.contains(&(seg_id.clone(), hostname.to_string())) {
                    report
                        .chassis_missing_segment_mappings
                        .push((seg_id.clone(), hostname.to_string()));
                }
            }
        }
    }

    // QoS reconciliation check: ensure ports with effective QoS policies have
    // either an OVN QoS row (`external_ids["neutron:port_id"]`) or LSP `qos_*` options.
    let mut ovn_qos_port_ids: HashSet<String> = snap
        .ovn_nb_qos_rows
        .iter()
        .filter_map(|r| {
            r.get("external_ids")
                .and_then(|m| ovsdb_map_get(m, "neutron:port_id"))
                .map(str::to_string)
        })
        .collect();
    for p in &snap.ovn_nb_ports {
        if let Some(name) = p.get("name").and_then(Value::as_str) {
            if let Some(opts) = p.get("options") {
                if ovsdb_map_get(opts, "qos_max_rate").is_some()
                    || ovsdb_map_get(opts, "qos_min_rate").is_some()
                {
                    ovn_qos_port_ids.insert(name.to_string());
                }
            }
        }
    }
    for (port_id, _net_id) in &snap.db_qos_ports {
        if !ovn_qos_port_ids.contains(port_id) {
            report.missing_qos_ports.push(port_id.clone());
        }
    }

    // Trunk subport reconciliation check: ensure `parent_name` and `tag_request` match DB.
    let mut nb_port_trunk: HashMap<String, (Option<String>, Option<i64>)> = HashMap::new();
    for p in &snap.ovn_nb_ports {
        if let Some(name) = p.get("name").and_then(Value::as_str) {
            let parent = p.get("parent_name").and_then(Value::as_str).map(str::to_string);
            let tag = p.get("tag_request").and_then(Value::as_i64);
            nb_port_trunk.insert(name.to_string(), (parent, tag));
        }
    }
    for (subport_id, parent_id, vlan_tag) in &snap.db_subports {
        let ok = match nb_port_trunk.get(subport_id) {
            Some((Some(p), Some(t))) => p == parent_id && *t == i64::from(*vlan_tag),
            _ => false,
        };
        if !ok {
            report
                .missing_trunk_subports
                .push((subport_id.clone(), parent_id.clone(), *vlan_tag));
        }
    }

    // Port forwarding reconciliation check: ensure expected OVN Load_Balancer exists.
    let lb_names: HashSet<String> = snap
        .ovn_nb_load_balancers
        .iter()
        .filter_map(|lb| lb.get("name").and_then(Value::as_str).map(str::to_string))
        .collect();
    for (pf_id, fip_id, proto, ext_start, ext_end) in &snap.db_port_forwardings {
        let norm_proto = proto.trim().to_ascii_lowercase();
        let expected_name = if ext_start == ext_end {
            neutron_ovn::pf_lb_name(fip_id, &norm_proto, None)
        } else {
            neutron_ovn::pf_lb_name(fip_id, &norm_proto, Some(*ext_start))
        };
        if !lb_names.contains(&expected_name) {
            report.missing_port_forwardings.push(pf_id.clone());
        }
    }

    report
}

#[async_trait]
pub trait MaintenanceBackend: Send + Sync {
    async fn load_snapshot(&self) -> Result<MaintenanceSnapshot, String>;
    async fn ensure_segment_host_mapping(&self, segment_id: &str, host: &str) -> Result<bool, String>;
    async fn update_port_status(&self, port_id: &str, status: &str) -> Result<bool, String>;
    async fn repair_port_qos(&self, port_id: &str) -> Result<bool, String>;
    async fn repair_trunk_subport(
        &self,
        subport_id: &str,
        parent_port_id: &str,
        vlan_tag: i32,
    ) -> Result<bool, String>;
    async fn repair_port_forwarding(&self, pf_id: &str) -> Result<bool, String>;
    async fn cleanup_old_hash_ring(&self, cache_timeout_secs: i64) -> Result<u64, String>;
}

pub struct LiveMaintenanceBackend {
    store: Arc<NeutronStore>,
    nb_client: OvsdbClient,
    sb_client: OvsdbClient,
    ovn: LiveOvnClient,
}

impl LiveMaintenanceBackend {
    pub fn new(store: Arc<NeutronStore>, nb_conns: Vec<String>, sb_conns: Vec<String>) -> Self {
        Self::with_tls(store, nb_conns, sb_conns, None, None)
    }

    pub fn with_tls(
        store: Arc<NeutronStore>,
        nb_conns: Vec<String>,
        sb_conns: Vec<String>,
        nb_tls: Option<OvsdbTlsConfig>,
        sb_tls: Option<OvsdbTlsConfig>,
    ) -> Self {
        Self {
            store,
            nb_client: OvsdbClient::with_tls(nb_conns.clone(), nb_tls.clone()),
            sb_client: OvsdbClient::with_tls(sb_conns.clone(), sb_tls.clone()),
            ovn: LiveOvnClient::with_tls(nb_conns, sb_conns, nb_tls, sb_tls),
        }
    }
}

#[async_trait]
impl MaintenanceBackend for LiveMaintenanceBackend {
    async fn load_snapshot(&self) -> Result<MaintenanceSnapshot, String> {
        let db_network_ids = self.store.list_network_ids().await.map_err(|e| e.to_string())?;
        let db_ports = self.store.list_port_id_and_status().await.map_err(|e| e.to_string())?;
        let db_routers = self.store.list_router_id_and_status().await.map_err(|e| e.to_string())?;
        let db_segments = self
            .store
            .list_network_segments()
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|s| (s.id, s.network_id, s.physical_network))
            .collect();
        let db_segment_host_mappings = self
            .store
            .list_segment_host_mappings()
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|m| (m.segment_id, m.host))
            .collect();
        let db_qos_ports = self
            .store
            .list_ports_with_effective_qos()
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|(port_id, net_id, _pol)| (port_id, net_id))
            .collect();
        let db_subports = self
            .store
            .list_all_subports_with_parent()
            .await
            .map_err(|e| e.to_string())?;
        let db_port_forwardings = self
            .store
            .list_all_port_forwardings_with_fip()
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter_map(|pf| {
                Some((
                    pf.get("id")?.as_str()?.to_string(),
                    pf.get("floatingip_id")?.as_str()?.to_string(),
                    pf.get("protocol")?.as_str()?.to_string(),
                    pf.get("external_port_start")?.as_i64()? as i32,
                    pf.get("external_port_end")?.as_i64()? as i32,
                ))
            })
            .collect();

        let ovn_nb_switches = self
            .nb_client
            .list_logical_switches(OVN_NB_DB)
            .await
            .map_err(|e| e.to_string())?;
        let ovn_nb_ports = self
            .nb_client
            .select(
                OVN_NB_DB,
                "Logical_Switch_Port",
                vec![],
                Some(vec![
                    "_uuid",
                    "name",
                    "type",
                    "up",
                    "options",
                    "parent_name",
                    "tag_request",
                    "external_ids",
                ]),
            )
            .await
            .map_err(|e| e.to_string())?;
        let ovn_nb_routers = self
            .nb_client
            .list_logical_routers(OVN_NB_DB)
            .await
            .map_err(|e| e.to_string())?;
        let ovn_nb_qos_rows = self
            .nb_client
            .select(OVN_NB_DB, "QoS", vec![], Some(vec!["_uuid", "external_ids"]))
            .await
            .map_err(|e| e.to_string())?;
        let ovn_nb_load_balancers = self
            .nb_client
            .select(
                OVN_NB_DB,
                "Load_Balancer",
                vec![],
                Some(vec!["_uuid", "name", "external_ids"]),
            )
            .await
            .map_err(|e| e.to_string())?;
        let ovn_sb_chassis = self
            .sb_client
            .list_sb_chassis(OVN_SB_DB)
            .await
            .map_err(|e| e.to_string())?;

        Ok(MaintenanceSnapshot {
            db_network_ids,
            db_ports,
            db_routers,
            db_segments,
            db_segment_host_mappings,
            db_qos_ports,
            db_subports,
            db_port_forwardings,
            ovn_nb_switches,
            ovn_nb_ports,
            ovn_nb_routers,
            ovn_nb_qos_rows,
            ovn_nb_load_balancers,
            ovn_sb_chassis,
        })
    }

    async fn ensure_segment_host_mapping(&self, segment_id: &str, host: &str) -> Result<bool, String> {
        self.store
            .ensure_segment_host_mapping(segment_id, host)
            .await
            .map_err(|e| e.to_string())
    }

    async fn update_port_status(&self, port_id: &str, status: &str) -> Result<bool, String> {
        self.store
            .rpc_update_port_status(port_id, status)
            .await
            .map_err(|e| e.to_string())
    }

    async fn repair_port_qos(&self, port_id: &str) -> Result<bool, String> {
        let port = match self.store.get_port(port_id).await {
            Ok(p) => p,
            Err(neutron_db::DbError::NotFound(_)) => return Ok(false),
            Err(e) => return Err(e.to_string()),
        };
        if port.device_owner.starts_with("network:") || port.binding_vnic_type == "direct" {
            return Ok(false);
        }
        let effective_policy_id = port
            .qos_policy_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                port.qos_network_policy_id
                    .as_deref()
                    .filter(|s| !s.is_empty())
            });
        let Some(policy_id) = effective_policy_id else {
            return Ok(false);
        };
        let pol = self
            .store
            .get_qos_policy(policy_id)
            .await
            .map_err(|e| e.to_string())?;
        let is_physical_network = match self.store.get_network(&port.network_id).await {
            Ok(net) => net
                .segments
                .iter()
                .any(|s| matches!(s.network_type.as_str(), "flat" | "vlan")),
            Err(_) => false,
        };
        let spec = OvnPortQosSpec {
            port_id: port.id,
            network_id: port.network_id,
            is_physical_network,
            rules: qos_rules_from_policy_json(&pol.rules),
        };
        self.ovn
            .sync_port_qos(&spec)
            .await
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    async fn repair_trunk_subport(
        &self,
        subport_id: &str,
        parent_port_id: &str,
        vlan_tag: i32,
    ) -> Result<bool, String> {
        let spec = OvnSubPortSpec {
            port_id: subport_id.to_string(),
            segmentation_type: "vlan".to_string(),
            segmentation_id: vlan_tag,
        };
        self.ovn
            .sync_trunk_subports_attach(parent_port_id, &[spec])
            .await
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    async fn repair_port_forwarding(&self, pf_id: &str) -> Result<bool, String> {
        let all_pfs = self
            .store
            .list_all_port_forwardings_with_fip()
            .await
            .map_err(|e| e.to_string())?;
        let Some(pf) = all_pfs
            .into_iter()
            .find(|r| r.get("id").and_then(Value::as_str) == Some(pf_id))
        else {
            return Ok(false);
        };
        let (Some(fip_id), Some(fip_addr), Some(router_id)) = (
            pf.get("floatingip_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty()),
            pf.get("floating_ip_address")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty()),
            pf.get("router_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty()),
        ) else {
            return Ok(false);
        };
        let spec = pf_value_to_ovn_spec(&pf, fip_id, fip_addr, router_id);
        self.ovn
            .sync_port_forwarding_upsert(&spec)
            .await
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    async fn cleanup_old_hash_ring(&self, cache_timeout_secs: i64) -> Result<u64, String> {
        self.store
            .cleanup_old_hash_ring_nodes(cache_timeout_secs)
            .await
            .map_err(|e| e.to_string())
    }
}

pub async fn run_maintenance_cycle(
    backend: &dyn MaintenanceBackend,
    reconcile: bool,
    cache_timeout_secs: i64,
) -> Result<MaintenanceReport, String> {
    let snap = backend.load_snapshot().await?;
    let mut report = compute_maintenance_diff(&snap);

    if reconcile {
        for (seg_id, host) in &report.chassis_missing_segment_mappings {
            if backend.ensure_segment_host_mapping(seg_id, host).await? {
                report.segment_host_mappings_updated += 1;
                info!(segment_id = %seg_id, host = %host, "Updated SegmentHostMapping from OVN SB chassis");
            }
        }
        for (port_id, old_status, target_status) in &report.status_mismatches {
            if backend.update_port_status(port_id, target_status).await? {
                report.port_statuses_updated += 1;
                info!(
                    port_id = %port_id,
                    from = %old_status,
                    to = %target_status,
                    "Reconciled Neutron port status with OVN NB Logical_Switch_Port"
                );
            }
        }
        for port_id in &report.missing_qos_ports {
            match backend.repair_port_qos(port_id).await {
                Ok(true) => {
                    report.qos_ports_repaired += 1;
                    info!(port_id = %port_id, "Repaired missing OVN QoS configuration for port");
                }
                Ok(false) => {}
                Err(e) => {
                    warn!(port_id = %port_id, error = %e, "Failed repairing OVN QoS for port; continuing maintenance cycle");
                }
            }
        }
        for (subport_id, parent_id, vlan_tag) in &report.missing_trunk_subports {
            match backend
                .repair_trunk_subport(subport_id, parent_id, *vlan_tag)
                .await
            {
                Ok(true) => {
                    report.trunk_subports_repaired += 1;
                    info!(
                        subport_id = %subport_id,
                        parent_port_id = %parent_id,
                        vlan_tag = *vlan_tag,
                        "Repaired missing OVN trunk subport binding"
                    );
                }
                Ok(false) => {}
                Err(e) => {
                    warn!(
                        subport_id = %subport_id,
                        parent_port_id = %parent_id,
                        vlan_tag = *vlan_tag,
                        error = %e,
                        "Failed repairing OVN trunk subport; continuing maintenance cycle"
                    );
                }
            }
        }
        for pf_id in &report.missing_port_forwardings {
            match backend.repair_port_forwarding(pf_id).await {
                Ok(true) => {
                    report.port_forwardings_repaired += 1;
                    info!(pf_id = %pf_id, "Repaired missing OVN port forwarding Load_Balancer");
                }
                Ok(false) => {}
                Err(e) => {
                    warn!(pf_id = %pf_id, error = %e, "Failed repairing OVN port forwarding; continuing maintenance cycle");
                }
            }
        }
    }

    report.stale_hash_ring_removed = backend.cleanup_old_hash_ring(cache_timeout_secs).await?;
    if !report.missing_switches.is_empty()
        || !report.missing_ports.is_empty()
        || !report.missing_routers.is_empty()
        || !report.missing_qos_ports.is_empty()
        || !report.missing_trunk_subports.is_empty()
        || !report.missing_port_forwardings.is_empty()
    {
        warn!(
            missing_switches = report.missing_switches.len(),
            missing_ports = report.missing_ports.len(),
            missing_routers = report.missing_routers.len(),
            missing_qos_ports = report.missing_qos_ports.len(),
            missing_trunk_subports = report.missing_trunk_subports.len(),
            missing_port_forwardings = report.missing_port_forwardings.len(),
            "Detected Neutron MariaDB vs OVN NB drift"
        );
    }
    Ok(report)
}

pub struct OvnMaintenanceWorker {
    pub node_uuid: String,
    pub hostname: String,
    pub store: Arc<NeutronStore>,
    pub backend: Arc<dyn MaintenanceBackend>,
    pub touch_interval_secs: u64,
    pub maintenance_interval_secs: u64,
    pub cache_timeout_secs: i64,
    pub reconcile: bool,
}

impl OvnMaintenanceWorker {
    pub async fn touch_once(&self) -> Result<(), String> {
        let updated = self
            .store
            .touch_hash_ring_node(&self.node_uuid)
            .await
            .map_err(|e| e.to_string())?;
        if updated == 0 {
            self.store
                .register_hash_ring_node(&self.node_uuid, HASH_RING_GROUP_NAME, &self.hostname)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}
