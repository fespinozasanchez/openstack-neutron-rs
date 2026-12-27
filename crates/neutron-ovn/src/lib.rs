pub mod ovsdb;
pub mod port_forwarding;
pub mod qos;
pub mod trunk;

pub use port_forwarding::{
    ExpandedPortForwardingVip, OvnPortForwardingSpec, PORT_FORWARDING_PLUGIN,
    PORT_FORWARDING_PREFIX, build_port_forwarding_delete_ops, build_port_forwarding_upsert_ops,
    expand_port_forwarding_vips, format_endpoint, normalize_pf_protocol, pf_lb_name,
    pf_value_to_ovn_spec,
};
pub use qos::{
    LSP_OPTION_QOS_BURST, LSP_OPTION_QOS_MAX_RATE, LSP_OPTION_QOS_MIN_RATE,
    OVN_FIP_EXT_ID_KEY, OVN_PORT_EXT_ID_KEY, OVN_QOS_DEFAULT_RULE_PRIORITY,
    OVN_QOS_FIP_RULE_PRIORITY, OVN_ROUTER_ID_EXT_ID_KEY, OvnFipQosSpec, OvnPortQosSpec,
    OvnQosBandwidthLimitRule, OvnQosDscpRule, OvnQosMinBandwidthRule, OvnQosRuleSet,
    OvnRouterGwQosSpec, build_fip_qos_sync_ops, build_lsp_qos_options, build_port_qos_sync_ops,
    build_qos_row, build_qos_row_with_match, build_qos_rule_match, build_router_gw_qos_sync_ops,
    merge_lsp_qos_options, ovn_qos_direction, qos_rules_from_policy_json, validate_dscp_mark,
};
pub use trunk::{
    OvnSubPortSpec, TRUNK_SUBPORT_OWNER, build_trunk_subports_attach_ops,
    build_trunk_subports_detach_ops, validate_subport_spec,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ovsdb::{OvnError, OvsdbClient, OvsdbTlsConfig, ovsdb_map, ovsdb_map_get, ovsdb_set};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use tracing::error;

pub const OVN_NB_DB: &str = "OVN_Northbound";
pub const OVN_SB_DB: &str = "OVN_Southbound";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OvnAgentInfo {
    pub id: String,
    pub agent_type: String,
    pub binary: String,
    pub topic: String,
    pub host: String,
    pub admin_state_up: bool,
    pub alive: bool,
    pub availability_zone: String,
    pub description: String,
    pub created_at: DateTime<Utc>,
    pub heartbeat_timestamp: DateTime<Utc>,
    pub configurations: Value,
}

#[derive(Debug, Clone)]
pub struct OvnPortSpec {
    pub port_id: String,
    pub network_id: String,
    pub mac_address: String,
    pub ip_addresses: Vec<String>,
    pub subnet_ids: Vec<String>,
    pub cidrs: Vec<String>,
    pub project_id: String,
    pub revision_number: i64,
    pub port_security_enabled: bool,
    pub allowed_address_pairs: Vec<(String, Option<String>)>,
    pub host_id: Option<String>,
    pub device_owner: String,
    pub device_id: String,
    pub security_group_ids: Vec<String>,
    pub parent_port_id: Option<String>,
    pub vlan_tag: Option<i32>,
    pub admin_state_up: bool,
}

#[derive(Debug, Clone)]
pub struct OvnSgRuleSpec {
    pub rule_id: String,
    pub sg_id: String,
    pub direction: String,
    pub ethertype: String,
    pub protocol: Option<String>,
    pub port_range_min: Option<i32>,
    pub port_range_max: Option<i32>,
    pub remote_ip_prefix: Option<String>,
    pub remote_group_id: Option<String>,
    pub remote_address_group_id: Option<String>,
    pub stateful: bool,
}

#[derive(Debug, Clone)]
pub struct OvnFloatingIpSpec {
    pub fip_id: String,
    pub router_id: String,
    pub network_id: String,
    pub floating_ip: String,
    pub fixed_ip: String,
    pub port_id: String,
    pub external_mac: Option<String>,
    pub revision_number: i64,
}

#[derive(Debug, Clone)]
pub struct OvnSubnetDhcpSpec {
    pub subnet_id: String,
    pub network_id: String,
    pub cidr: String,
    pub ip_version: i32,
    pub gateway_ip: Option<String>,
    pub metadata_ip: Option<String>,
    pub enable_dhcp: bool,
    pub dns_nameservers: Vec<String>,
    pub host_routes: Vec<(String, String)>,
    pub mtu: Option<i32>,
    pub revision_number: i64,
    pub port_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct OvnRouterInterfaceSpec {
    pub router_id: String,
    pub port_id: String,
    pub network_id: String,
    pub mac_address: String,
    pub networks: Vec<String>,
    pub revision_number: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvnDefaultRouteSpec {
    pub ip_prefix: String,
    pub nexthop: String,
    pub subnet_id: String,
}

#[derive(Debug, Clone)]
pub struct OvnRouterGatewaySpec {
    pub router_id: String,
    pub port_id: String,
    pub network_id: String,
    pub mac_address: String,
    pub networks: Vec<String>,
    pub subnet_ids: Vec<String>,
    pub external_ip: Option<String>,
    pub snat_cidrs: Vec<String>,
    pub enable_snat: bool,
    pub gateway_chassis_names: Vec<String>,
    pub gateway_mtu: Option<i32>,
    pub reside_on_redirect_chassis: bool,
    pub default_routes: Vec<OvnDefaultRouteSpec>,
    pub revision_number: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvnStaticRouteSpec {
    pub destination: String,
    pub nexthop: String,
}

/// Strategy trait for OVN NB/SB synchronization so unit tests can use `NoopOvnBackend`.
#[async_trait]
pub trait OvnBackend: Send + Sync {
    async fn health_check(&self) -> Result<(), OvnError>;
    async fn sync_network_create(
        &self,
        network_id: &str,
        name: &str,
        network_type: Option<&str>,
        physical_network: Option<&str>,
        segmentation_id: Option<i32>,
    ) -> Result<(), OvnError>;
    async fn sync_network_update(
        &self,
        network_id: &str,
        name: &str,
        revision_number: i64,
    ) -> Result<(), OvnError>;
    async fn sync_network_delete(&self, network_id: &str) -> Result<(), OvnError>;
    async fn sync_port_create(&self, spec: &OvnPortSpec) -> Result<(), OvnError>;
    async fn sync_port_update(&self, spec: &OvnPortSpec) -> Result<(), OvnError>;
    async fn sync_port_delete(&self, port_id: &str, network_id: &str) -> Result<(), OvnError>;
    async fn sync_sg_create(&self, sg_id: &str, name: &str) -> Result<(), OvnError>;
    async fn sync_sg_delete(&self, sg_id: &str) -> Result<(), OvnError>;
    async fn sync_sg_rule_create(&self, spec: &OvnSgRuleSpec) -> Result<(), OvnError>;
    async fn sync_sg_rule_delete(&self, rule_id: &str, sg_id: &str) -> Result<(), OvnError>;
    async fn sync_router_create(&self, router_id: &str, name: &str) -> Result<(), OvnError>;
    async fn sync_router_delete(&self, router_id: &str) -> Result<(), OvnError>;
    async fn sync_router_interface_add(
        &self,
        spec: &OvnRouterInterfaceSpec,
    ) -> Result<(), OvnError>;
    async fn sync_router_interface_remove(
        &self,
        router_id: &str,
        port_id: &str,
        network_id: &str,
    ) -> Result<(), OvnError>;
    async fn sync_router_gateway_set(&self, spec: &OvnRouterGatewaySpec) -> Result<(), OvnError>;
    async fn sync_router_gateway_clear(
        &self,
        router_id: &str,
        gw_port_id: Option<&str>,
        gw_network_id: Option<&str>,
    ) -> Result<(), OvnError>;
    async fn sync_router_static_routes(
        &self,
        router_id: &str,
        routes: &[OvnStaticRouteSpec],
    ) -> Result<(), OvnError>;
    async fn sync_router_snat_add(
        &self,
        router_id: &str,
        external_ip: &str,
        logical_ip: &str,
    ) -> Result<(), OvnError>;
    async fn sync_router_snat_remove(
        &self,
        router_id: &str,
        logical_ip: &str,
    ) -> Result<(), OvnError>;
    async fn sync_router_gateway_options(
        &self,
        gw_port_id: &str,
        gateway_mtu: Option<i32>,
        reside_on_redirect_chassis: bool,
    ) -> Result<(), OvnError>;
    async fn sync_floatingip_associate(&self, spec: &OvnFloatingIpSpec) -> Result<(), OvnError>;
    async fn sync_floatingip_disassociate(
        &self,
        router_id: &str,
        floating_ip: &str,
    ) -> Result<(), OvnError>;
    async fn sync_address_group_upsert(
        &self,
        group_id: &str,
        addresses: &[String],
    ) -> Result<(), OvnError>;
    async fn sync_address_group_delete(&self, group_id: &str) -> Result<(), OvnError>;
    async fn sync_subnet_dhcp(&self, spec: &OvnSubnetDhcpSpec) -> Result<(), OvnError>;
    async fn sync_subnet_dhcp_delete(&self, subnet_id: &str) -> Result<(), OvnError>;
    async fn sync_port_qos(&self, spec: &OvnPortQosSpec) -> Result<(), OvnError>;
    async fn sync_fip_qos(&self, spec: &OvnFipQosSpec) -> Result<(), OvnError>;
    async fn sync_router_gw_qos(&self, spec: &OvnRouterGwQosSpec) -> Result<(), OvnError>;
    async fn sync_port_forwarding_upsert(
        &self,
        spec: &OvnPortForwardingSpec,
    ) -> Result<(), OvnError>;
    async fn sync_port_forwarding_delete(
        &self,
        spec: &OvnPortForwardingSpec,
    ) -> Result<(), OvnError>;
    async fn sync_trunk_subports_attach(
        &self,
        parent_port_id: &str,
        subports: &[OvnSubPortSpec],
    ) -> Result<(), OvnError>;
    async fn sync_trunk_subports_detach(
        &self,
        subports: &[OvnSubPortSpec],
    ) -> Result<(), OvnError>;
    async fn list_sb_agents(&self) -> Result<Vec<OvnAgentInfo>, OvnError>;
    async fn list_sb_port_up_map(&self) -> Result<HashMap<String, bool>, OvnError>;
}

pub struct NoopOvnBackend;

#[async_trait]
impl OvnBackend for NoopOvnBackend {
    async fn health_check(&self) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_network_create(
        &self,
        _network_id: &str,
        _name: &str,
        _network_type: Option<&str>,
        _physical_network: Option<&str>,
        _segmentation_id: Option<i32>,
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_network_update(
        &self,
        _network_id: &str,
        _name: &str,
        _revision_number: i64,
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_network_delete(&self, _network_id: &str) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_port_create(&self, _spec: &OvnPortSpec) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_port_update(&self, _spec: &OvnPortSpec) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_port_delete(&self, _port_id: &str, _network_id: &str) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_sg_create(&self, _sg_id: &str, _name: &str) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_sg_delete(&self, _sg_id: &str) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_sg_rule_create(&self, _spec: &OvnSgRuleSpec) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_sg_rule_delete(&self, _rule_id: &str, _sg_id: &str) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_router_create(&self, _router_id: &str, _name: &str) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_router_delete(&self, _router_id: &str) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_router_interface_add(
        &self,
        _spec: &OvnRouterInterfaceSpec,
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_router_interface_remove(
        &self,
        _router_id: &str,
        _port_id: &str,
        _network_id: &str,
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_router_gateway_set(&self, _spec: &OvnRouterGatewaySpec) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_router_gateway_clear(
        &self,
        _router_id: &str,
        _gw_port_id: Option<&str>,
        _gw_network_id: Option<&str>,
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_router_static_routes(
        &self,
        _router_id: &str,
        _routes: &[OvnStaticRouteSpec],
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_router_snat_add(
        &self,
        _router_id: &str,
        _external_ip: &str,
        _logical_ip: &str,
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_router_snat_remove(
        &self,
        _router_id: &str,
        _logical_ip: &str,
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_router_gateway_options(
        &self,
        _gw_port_id: &str,
        _gateway_mtu: Option<i32>,
        _reside_on_redirect_chassis: bool,
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_floatingip_associate(&self, _spec: &OvnFloatingIpSpec) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_floatingip_disassociate(
        &self,
        _router_id: &str,
        _floating_ip: &str,
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_address_group_upsert(
        &self,
        _group_id: &str,
        _addresses: &[String],
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_address_group_delete(&self, _group_id: &str) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_subnet_dhcp(&self, _spec: &OvnSubnetDhcpSpec) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_subnet_dhcp_delete(&self, _subnet_id: &str) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_port_qos(&self, _spec: &OvnPortQosSpec) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_fip_qos(&self, _spec: &OvnFipQosSpec) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_router_gw_qos(&self, _spec: &OvnRouterGwQosSpec) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_port_forwarding_upsert(
        &self,
        _spec: &OvnPortForwardingSpec,
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_port_forwarding_delete(
        &self,
        _spec: &OvnPortForwardingSpec,
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_trunk_subports_attach(
        &self,
        _parent_port_id: &str,
        _subports: &[OvnSubPortSpec],
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn sync_trunk_subports_detach(
        &self,
        _subports: &[OvnSubPortSpec],
    ) -> Result<(), OvnError> {
        Ok(())
    }
    async fn list_sb_agents(&self) -> Result<Vec<OvnAgentInfo>, OvnError> {
        Ok(Vec::new())
    }
    async fn list_sb_port_up_map(&self) -> Result<HashMap<String, bool>, OvnError> {
        Ok(HashMap::new())
    }
}

pub struct LiveOvnClient {
    nb: OvsdbClient,
    sb: OvsdbClient,
    agent_down_time_secs: i64,
}

impl LiveOvnClient {
    pub fn new(nb_connections: Vec<String>, sb_connections: Vec<String>) -> Self {
        Self::with_tls(nb_connections, sb_connections, None, None)
    }

    pub fn with_tls(
        nb_connections: Vec<String>,
        sb_connections: Vec<String>,
        nb_tls: Option<OvsdbTlsConfig>,
        sb_tls: Option<OvsdbTlsConfig>,
    ) -> Self {
        Self {
            nb: OvsdbClient::with_tls(nb_connections, nb_tls),
            sb: OvsdbClient::with_tls(sb_connections, sb_tls),
            agent_down_time_secs: 75,
        }
    }

    pub fn with_agent_down_time(mut self, secs: i64) -> Self {
        self.agent_down_time_secs = secs.max(1);
        self
    }

    pub fn ovn_ls_name(network_id: &str) -> String {
        format!("neutron-{network_id}")
    }

    pub fn ovn_lr_name(router_id: &str) -> String {
        format!("neutron-{router_id}")
    }

    pub fn ovn_lrp_name(port_id: &str) -> String {
        format!("lrp-{port_id}")
    }

    pub fn build_network_update_ops(network_id: &str, name: &str, revision_number: i64) -> Vec<Value> {
        let rev = revision_number.to_string();
        vec![json!({
            "op": "update",
            "table": "Logical_Switch",
            "where": [["name", "==", Self::ovn_ls_name(network_id)]],
            "row": {
                "external_ids": ovsdb_map(&[
                    ("neutron:network_name", name),
                    ("neutron:revision_number", rev.as_str()),
                ])
            }
        })]
    }

    pub fn build_router_interface_add_ops(spec: &OvnRouterInterfaceSpec) -> Vec<Value> {
        let lr_name = Self::ovn_lr_name(&spec.router_id);
        let ls_name = Self::ovn_ls_name(&spec.network_id);
        let lrp_name = Self::ovn_lrp_name(&spec.port_id);
        let rev = spec.revision_number.to_string();
        let net_vals: Vec<Value> = spec.networks.iter().map(|n| json!(n)).collect();
        vec![
            json!({
                "op": "insert",
                "table": "Logical_Router_Port",
                "uuid-name": "lrp_new",
                "row": {
                    "name": lrp_name,
                    "mac": spec.mac_address,
                    "networks": ovsdb_set(net_vals),
                    "external_ids": ovsdb_map(&[
                        ("neutron:network_name", ls_name.as_str()),
                        ("neutron:revision_number", rev.as_str()),
                        ("neutron:router_name", lr_name.as_str()),
                    ])
                }
            }),
            json!({
                "op": "mutate",
                "table": "Logical_Router",
                "where": [["name", "==", lr_name]],
                "mutations": [["ports", "insert", ["named-uuid", "lrp_new"]]]
            }),
            json!({
                "op": "insert",
                "table": "Logical_Switch_Port",
                "uuid-name": "lsp_peer",
                "row": {
                    "name": spec.port_id,
                    "type": "router",
                    "addresses": ovsdb_set(vec![json!("router")]),
                    "options": ovsdb_map(&[("router-port", lrp_name.as_str())]),
                    "external_ids": ovsdb_map(&[
                        ("neutron:network_name", ls_name.as_str()),
                        ("neutron:revision_number", rev.as_str()),
                        ("neutron:router_name", lr_name.as_str()),
                    ])
                }
            }),
            json!({
                "op": "mutate",
                "table": "Logical_Switch",
                "where": [["name", "==", ls_name]],
                "mutations": [["ports", "insert", ["named-uuid", "lsp_peer"]]]
            }),
        ]
    }

    pub const MAX_GATEWAY_CHASSIS: usize = 5;

    pub fn select_gateway_chassis_names(chassis_rows: &[Value]) -> Vec<String> {
        let mut names: Vec<String> = chassis_rows
            .iter()
            .filter(|ch| {
                ch.get("other_config")
                    .and_then(|m| ovsdb_map_get(m, "ovn-cms-options"))
                    .map(|opts| {
                        opts.split(',')
                            .map(str::trim)
                            .any(|opt| opt == "enable-chassis-as-gw")
                    })
                    .unwrap_or(false)
            })
            .filter_map(|ch| ch.get("name").and_then(Value::as_str).map(String::from))
            .collect();
        names.sort();
        names.truncate(Self::MAX_GATEWAY_CHASSIS);
        names
    }

    pub fn build_dhcp_classless_static_routes(
        gateway_ip: Option<&str>,
        metadata_ip: Option<&str>,
        host_routes: &[(String, String)],
    ) -> Option<String> {
        let mut routes: Vec<String> = Vec::new();
        if let Some(meta_ip) = metadata_ip.map(str::trim).filter(|m| !m.is_empty())
            && !host_routes.iter().any(|(d, _)| d == "169.254.169.254/32")
        {
            routes.push(format!("169.254.169.254/32,{meta_ip}"));
        }
        for (dst, nh) in host_routes {
            routes.push(format!("{dst},{nh}"));
        }
        if let Some(gw_ip) = gateway_ip.map(str::trim).filter(|g| !g.is_empty())
            && !host_routes.iter().any(|(d, _)| d == "0.0.0.0/0")
        {
            routes.push(format!("0.0.0.0/0,{gw_ip}"));
        }
        if routes.is_empty() {
            None
        } else {
            Some(format!("{{{}}}", routes.join(", ")))
        }
    }

    pub fn build_router_gateway_options_ops(
        gw_port_id: &str,
        gateway_mtu: Option<i32>,
        reside_on_redirect_chassis: bool,
    ) -> Vec<Value> {
        let lrp_name = Self::ovn_lrp_name(gw_port_id);
        let mtu_str = gateway_mtu.map(|m| m.to_string());
        let mut opts: Vec<(&str, &str)> = Vec::new();
        if let Some(ref m) = mtu_str {
            opts.push(("gateway_mtu", m.as_str()));
        }
        if reside_on_redirect_chassis {
            opts.push(("reside-on-redirect-chassis", "true"));
        }
        vec![json!({
            "op": "update",
            "table": "Logical_Router_Port",
            "where": [["name", "==", lrp_name]],
            "row": { "options": ovsdb_map(&opts) }
        })]
    }

    pub fn build_snat_add_ops(router_id: &str, external_ip: &str, logical_ip: &str) -> Vec<Value> {
        let lr_name = Self::ovn_lr_name(router_id);
        vec![
            json!({
                "op": "insert",
                "table": "NAT",
                "uuid-name": "nat_snat_new",
                "row": {
                    "type": "snat",
                    "external_ip": external_ip,
                    "logical_ip": logical_ip,
                    "external_ids": ovsdb_map(&[
                        ("neutron:router_name", lr_name.as_str()),
                    ])
                }
            }),
            json!({
                "op": "mutate",
                "table": "Logical_Router",
                "where": [["name", "==", lr_name]],
                "mutations": [["nat", "insert", ["named-uuid", "nat_snat_new"]]]
            }),
        ]
    }

    pub fn build_snat_remove_ops(
        router_id: &str,
        existing_nat_rows: &[Value],
        logical_ip: &str,
    ) -> Vec<Value> {
        let lr_name = Self::ovn_lr_name(router_id);
        let mut ops = Vec::new();
        for row in existing_nat_rows {
            let owned = row
                .get("external_ids")
                .and_then(|m| ovsdb_map_get(m, "neutron:router_name"))
                == Some(lr_name.as_str());
            let matches_ip = row.get("logical_ip").and_then(Value::as_str) == Some(logical_ip);
            if owned && matches_ip && let Some(uuid_val) = row.get("_uuid").cloned() {
                ops.push(json!({
                    "op": "mutate",
                    "table": "Logical_Router",
                    "where": [["name", "==", lr_name]],
                    "mutations": [["nat", "delete", uuid_val.clone()]]
                }));
                ops.push(json!({
                    "op": "delete",
                    "table": "NAT",
                    "where": [["_uuid", "==", uuid_val]]
                }));
            }
        }
        ops
    }

    pub fn build_router_gateway_set_ops(spec: &OvnRouterGatewaySpec) -> Vec<Value> {
        let lr_name = Self::ovn_lr_name(&spec.router_id);
        let ls_name = Self::ovn_ls_name(&spec.network_id);
        let lrp_name = Self::ovn_lrp_name(&spec.port_id);
        let rev = spec.revision_number.to_string();
        let net_vals: Vec<Value> = spec.networks.iter().map(|n| json!(n)).collect();
        let subnet_ids_joined = spec.subnet_ids.join(" ");
        let mut ops = Vec::new();

        // 1. Schedule Gateway_Chassis rows in descending priority (1:1 with Python OVN driver)
        let mut gw_chassis_refs: Vec<Value> = Vec::new();
        let chassis_slice: Vec<&str> = spec
            .gateway_chassis_names
            .iter()
            .take(Self::MAX_GATEWAY_CHASSIS)
            .map(String::as_str)
            .collect();
        let total = chassis_slice.len();
        for (idx, ch_name) in chassis_slice.iter().enumerate() {
            let named = format!("gwc_{idx}");
            let priority = (total - idx) as i64;
            ops.push(json!({
                "op": "insert",
                "table": "Gateway_Chassis",
                "uuid-name": named,
                "row": {
                    "name": format!("{lrp_name}_{ch_name}"),
                    "chassis_name": ch_name,
                    "priority": priority
                }
            }));
            gw_chassis_refs.push(json!(["named-uuid", named]));
        }

        // 2. Gateway Logical_Router_Port
        let mtu_str = spec.gateway_mtu.map(|m| m.to_string());
        let mut lrp_opts: Vec<(&str, &str)> = Vec::new();
        if let Some(ref m) = mtu_str {
            lrp_opts.push(("gateway_mtu", m.as_str()));
        }
        if spec.reside_on_redirect_chassis {
            lrp_opts.push(("reside-on-redirect-chassis", "true"));
        }
        let mut lrp_ext_ids: Vec<(&str, &str)> = vec![
            ("neutron:is_ext_gw", "True"),
            ("neutron:network_name", ls_name.as_str()),
            ("neutron:revision_number", rev.as_str()),
            ("neutron:router_name", lr_name.as_str()),
        ];
        if !subnet_ids_joined.is_empty() {
            lrp_ext_ids.push(("neutron:subnet_ids", subnet_ids_joined.as_str()));
        }
        let mut lrp_row = serde_json::Map::new();
        lrp_row.insert("name".into(), json!(lrp_name));
        lrp_row.insert("mac".into(), json!(spec.mac_address));
        lrp_row.insert("networks".into(), ovsdb_set(net_vals));
        if !lrp_opts.is_empty() {
            lrp_row.insert("options".into(), ovsdb_map(&lrp_opts));
        }
        if !gw_chassis_refs.is_empty() {
            lrp_row.insert("gateway_chassis".into(), ovsdb_set(gw_chassis_refs));
        }
        lrp_row.insert("external_ids".into(), ovsdb_map(&lrp_ext_ids));

        ops.push(json!({
            "op": "insert",
            "table": "Logical_Router_Port",
            "uuid-name": "lrp_gw",
            "row": Value::Object(lrp_row)
        }));
        ops.push(json!({
            "op": "mutate",
            "table": "Logical_Router",
            "where": [["name", "==", lr_name]],
            "mutations": [["ports", "insert", ["named-uuid", "lrp_gw"]]]
        }));

        // 3. Gateway peer Logical_Switch_Port (1:1 options matching Python OVN driver)
        ops.push(json!({
            "op": "insert",
            "table": "Logical_Switch_Port",
            "uuid-name": "lsp_gw",
            "row": {
                "name": spec.port_id,
                "type": "router",
                "enabled": true,
                "addresses": ovsdb_set(vec![json!("router")]),
                "options": ovsdb_map(&[
                    ("exclude-lb-vips-from-garp", "true"),
                    ("nat-addresses", "router"),
                    ("router-port", lrp_name.as_str()),
                ]),
                "external_ids": ovsdb_map(&[
                    ("neutron:device_id", spec.router_id.as_str()),
                    ("neutron:device_owner", "network:router_gateway"),
                    ("neutron:network_name", ls_name.as_str()),
                    ("neutron:revision_number", rev.as_str()),
                    ("neutron:router_name", lr_name.as_str()),
                ])
            }
        }));
        ops.push(json!({
            "op": "mutate",
            "table": "Logical_Switch",
            "where": [["name", "==", ls_name]],
            "mutations": [["ports", "insert", ["named-uuid", "lsp_gw"]]]
        }));

        // 4. Default route(s) 0.0.0.0/0 (or ::/0) -> external subnet gateway_ip
        for (idx, dr) in spec.default_routes.iter().enumerate() {
            if dr.nexthop.trim().is_empty() {
                continue;
            }
            let named = format!("sr_gw_{idx}");
            ops.push(json!({
                "op": "insert",
                "table": "Logical_Router_Static_Route",
                "uuid-name": named,
                "row": {
                    "ip_prefix": dr.ip_prefix,
                    "nexthop": dr.nexthop,
                    "external_ids": ovsdb_map(&[
                        ("neutron:is_ext_gw", "true"),
                        ("neutron:is_static_route", "true"),
                        ("neutron:subnet_id", dr.subnet_id.as_str()),
                        ("neutron:router_name", lr_name.as_str()),
                    ])
                }
            }));
            ops.push(json!({
                "op": "mutate",
                "table": "Logical_Router",
                "where": [["name", "==", lr_name]],
                "mutations": [["static_routes", "insert", ["named-uuid", named]]]
            }));
        }

        // 5. SNAT rules for all attached internal subnets when enable_snat is true
        if spec.enable_snat {
            if let Some(ext_ip) = spec.external_ip.as_deref().filter(|s| !s.is_empty()) {
                for (idx, cidr) in spec.snat_cidrs.iter().enumerate() {
                    let named = format!("nat_snat_{idx}");
                    ops.push(json!({
                        "op": "insert",
                        "table": "NAT",
                        "uuid-name": named,
                        "row": {
                            "type": "snat",
                            "external_ip": ext_ip,
                            "logical_ip": cidr,
                            "external_ids": ovsdb_map(&[
                                ("neutron:router_name", lr_name.as_str()),
                                ("neutron:revision_number", rev.as_str()),
                            ])
                        }
                    }));
                    ops.push(json!({
                        "op": "mutate",
                        "table": "Logical_Router",
                        "where": [["name", "==", lr_name]],
                        "mutations": [["nat", "insert", ["named-uuid", named]]]
                    }));
                }
            }
        }
        ops
    }

    pub fn build_static_route_ops(
        router_id: &str,
        existing_rows: &[Value],
        desired: &[OvnStaticRouteSpec],
    ) -> Vec<Value> {
        let lr_name = Self::ovn_lr_name(router_id);
        let desired_set: std::collections::HashSet<(&str, &str)> = desired
            .iter()
            .map(|r| (r.destination.as_str(), r.nexthop.as_str()))
            .collect();
        let mut kept: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
        let mut ops = Vec::new();

        for row in existing_rows {
            let owned = row
                .get("external_ids")
                .and_then(|m| ovsdb_map_get(m, "neutron:router_name"))
                == Some(lr_name.as_str());
            let is_ext_gw = row
                .get("external_ids")
                .and_then(|m| ovsdb_map_get(m, "neutron:is_ext_gw"))
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !owned || is_ext_gw {
                continue;
            }
            let prefix = row.get("ip_prefix").and_then(|v| v.as_str()).unwrap_or("");
            let nexthop = row.get("nexthop").and_then(|v| v.as_str()).unwrap_or("");
            if desired_set.contains(&(prefix, nexthop)) {
                kept.insert((prefix.to_string(), nexthop.to_string()));
            } else if let Some(uuid_val) = row.get("_uuid").cloned() {
                ops.push(json!({
                    "op": "mutate",
                    "table": "Logical_Router",
                    "where": [["name", "==", lr_name]],
                    "mutations": [["static_routes", "delete", uuid_val.clone()]]
                }));
                ops.push(json!({
                    "op": "delete",
                    "table": "Logical_Router_Static_Route",
                    "where": [["_uuid", "==", uuid_val]]
                }));
            }
        }

        for (idx, rt) in desired.iter().enumerate() {
            if kept.contains(&(rt.destination.clone(), rt.nexthop.clone())) {
                continue;
            }
            let named = format!("sr_new_{idx}");
            ops.push(json!({
                "op": "insert",
                "table": "Logical_Router_Static_Route",
                "uuid-name": named,
                "row": {
                    "ip_prefix": rt.destination,
                    "nexthop": rt.nexthop,
                    "external_ids": ovsdb_map(&[
                        ("neutron:router_name", lr_name.as_str()),
                    ])
                }
            }));
            ops.push(json!({
                "op": "mutate",
                "table": "Logical_Router",
                "where": [["name", "==", lr_name]],
                "mutations": [["static_routes", "insert", ["named-uuid", named]]]
            }));
        }

        ops
    }

    pub fn ovn_pg_name(sg_id: &str) -> String {
        format!("pg_{}", sg_id.replace('-', "_"))
    }

    /// Upstream `utils.ovn_pg_addrset_name(sg_id, ip_version)`:
    /// `pg_<sg_uuid_with_underscores>_<ip4|ip6>`.
    pub fn ovn_pg_addrset_name(sg_id: &str, ip_version: &str) -> String {
        format!("pg_{}_{}", sg_id.replace('-', "_"), ip_version)
    }

    /// Upstream `utils.ovn_ag_addrset_name(ag_id, ip_version)`:
    /// `ag_<ag_uuid_with_underscores>_<ip4|ip6>`.
    pub fn ovn_ag_addrset_name(ag_id: &str, ip_version: &str) -> String {
        format!("ag_{}_{}", ag_id.replace('-', "_"), ip_version)
    }

    pub fn ovn_as_name(group_id: &str) -> String {
        Self::ovn_ag_addrset_name(group_id, "ip4")
    }

    /// Builds an OVN NB ACL `match` expression matching upstream `neutron/common/ovn/acl.py`.
    pub fn build_sg_rule_acl_match(spec: &OvnSgRuleSpec) -> String {
        let pg = Self::ovn_pg_name(&spec.sg_id);
        let port_dir = if spec.direction == "ingress" {
            "outport"
        } else {
            "inport"
        };
        let ip_ver = if spec.ethertype.eq_ignore_ascii_case("IPv6") {
            "ip6"
        } else {
            "ip4"
        };
        let field = if spec.direction == "ingress" {
            "src"
        } else {
            "dst"
        };
        let mut match_parts = vec![format!("{port_dir} == @{pg}"), ip_ver.to_string()];
        if let Some(cidr) = spec.remote_ip_prefix.as_deref().filter(|s| !s.is_empty()) {
            match_parts.push(format!("{ip_ver}.{field} == {cidr}"));
        }
        if let Some(rg_id) = spec.remote_group_id.as_deref().filter(|s| !s.is_empty()) {
            let addrset = Self::ovn_pg_addrset_name(rg_id, ip_ver);
            match_parts.push(format!("{ip_ver}.{field} == ${addrset}"));
        }
        if let Some(ag_id) = spec
            .remote_address_group_id
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            let addrset = Self::ovn_ag_addrset_name(ag_id, ip_ver);
            match_parts.push(format!("{ip_ver}.{field} == ${addrset}"));
        }
        if let Some(proto) = spec.protocol.as_deref().filter(|s| !s.is_empty()) {
            let p = proto.to_lowercase();
            // 1:1 with `neutron/common/ovn/acl.py`: icmp4/icmp6 follow ethertype, named protocols map to ip.proto.
            let is_v6 = spec.ethertype.eq_ignore_ascii_case("IPv6");
            let mapped = match p.as_str() {
                "icmp" | "1" | "icmpv6" | "ipv6-icmp" | "58" => {
                    if is_v6 { Some("icmp6") } else { Some("icmp4") }
                }
                "tcp" | "6" => Some("tcp"),
                "udp" | "17" => Some("udp"),
                "sctp" | "132" => Some("sctp"),
                _ => None,
            };
            if let Some(m) = mapped {
                match_parts.push(m.to_string());
                match m {
                    "tcp" | "udp" | "sctp" => match (spec.port_range_min, spec.port_range_max) {
                        (Some(min), Some(max)) if min == max => {
                            match_parts.push(format!("{m}.dst == {min}"));
                        }
                        (Some(min), Some(max)) => {
                            match_parts.push(format!("{min} <= {m}.dst <= {max}"));
                        }
                        (Some(min), None) => match_parts.push(format!("{m}.dst >= {min}")),
                        (None, Some(max)) => match_parts.push(format!("{m}.dst <= {max}")),
                        (None, None) => {}
                    },
                    "icmp4" | "icmp6" => {
                        if let Some(t) = spec.port_range_min {
                            match_parts.push(format!("{m}.type == {t}"));
                        }
                        if let Some(c) = spec.port_range_max {
                            match_parts.push(format!("{m}.code == {c}"));
                        }
                    }
                    _ => {}
                }
            } else if let Ok(num) = p.parse::<u8>() {
                match_parts.push(format!("ip.proto == {num}"));
            } else {
                // `neutron_lib.constants.IP_PROTOCOL_MAP` parity
                let num = match p.as_str() {
                    "ah" => Some(51),
                    "dccp" => Some(33),
                    "egp" => Some(8),
                    "esp" => Some(50),
                    "gre" => Some(47),
                    "igmp" => Some(2),
                    "ipip" => Some(4),
                    "ipv6-encap" => Some(41),
                    "ipv6-frag" => Some(44),
                    "ipv6-nonxt" => Some(59),
                    "ipv6-opts" => Some(60),
                    "ipv6-route" => Some(43),
                    "ospf" => Some(89),
                    "pgm" => Some(113),
                    "rsvp" => Some(46),
                    "udplite" => Some(136),
                    "vrrp" => Some(112),
                    _ => None,
                };
                if let Some(n) = num {
                    match_parts.push(format!("ip.proto == {n}"));
                } else {
                    match_parts.push(format!("ip.proto == {p}"));
                }
            }
        }
        match_parts.join(" && ")
    }

    /// Computes OVN agent liveness matching upstream `neutron_agent.py`:
    /// - Missing `Chassis_Private` row -> `false`
    /// - If `NB_Global.nb_cfg` and `Chassis_Private.nb_cfg` are both present and
    ///   `nb_global_cfg - chassis_nb_cfg <= 1` -> `true`
    /// - Otherwise alive iff `now_ms - nb_cfg_timestamp_ms < agent_down_time_secs * 1000`.
    pub fn is_chassis_alive(
        nb_global_cfg: Option<i64>,
        chassis_nb_cfg: Option<i64>,
        nb_cfg_timestamp_ms: Option<i64>,
        now_ms: i64,
        agent_down_time_secs: i64,
    ) -> bool {
        let Some(ts_ms) = nb_cfg_timestamp_ms else {
            return false;
        };
        if let (Some(global), Some(local)) = (nb_global_cfg, chassis_nb_cfg) {
            if global - local <= 1 {
                return true;
            }
        }
        let age_ms = now_ms.saturating_sub(ts_ms);
        age_ms < agent_down_time_secs.saturating_mul(1000)
    }

    /// Builds the OVN `port_security` set 1:1 with Python Neutron OVN driver:
    /// includes the port's primary MAC+fixed IPs plus any `allowed_address_pairs`
    /// (reusing the port MAC when a pair omits `mac_address`).
    pub fn build_port_security(spec: &OvnPortSpec) -> Value {
        if !spec.port_security_enabled {
            return ovsdb_set(vec![]);
        }
        let addr_entry = if spec.ip_addresses.is_empty() {
            spec.mac_address.clone()
        } else {
            format!("{} {}", spec.mac_address, spec.ip_addresses.join(" "))
        };
        let mut entries: Vec<Value> = vec![json!(addr_entry)];
        let mut by_mac: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for (ip, mac_opt) in &spec.allowed_address_pairs {
            let ip_trimmed = ip.trim();
            if ip_trimmed.is_empty() {
                continue;
            }
            let mac = mac_opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&spec.mac_address)
                .to_string();
            by_mac.entry(mac).or_default().push(ip_trimmed.to_string());
        }
        for (mac, ips) in by_mac {
            entries.push(json!(format!("{mac} {}", ips.join(" "))));
        }
        ovsdb_set(entries)
    }

    pub fn build_port_external_ids(spec: &OvnPortSpec) -> Value {
        let ls_name = Self::ovn_ls_name(&spec.network_id);
        let cidrs_joined = spec.cidrs.join(" ");
        let revision_str = spec.revision_number.to_string();
        let sg_ids_joined = spec.security_group_ids.join(" ");
        let host_id_str = spec.host_id.as_deref().unwrap_or("");
        let mut ext_ids = vec![
            ("neutron:cidrs", cidrs_joined.as_str()),
            ("neutron:device_id", spec.device_id.as_str()),
            ("neutron:device_owner", spec.device_owner.as_str()),
            ("neutron:network_name", ls_name.as_str()),
            ("neutron:project_id", spec.project_id.as_str()),
            ("neutron:revision_number", revision_str.as_str()),
            ("neutron:security_group_ids", sg_ids_joined.as_str()),
            ("neutron:vnic_type", "normal"),
        ];
        if !host_id_str.is_empty() {
            ext_ids.push(("neutron:host_id", host_id_str));
        }
        ovsdb_map(&ext_ids)
    }

    pub fn match_dhcp_options_uuids(
        rows: &[Value],
        subnet_ids: &[String],
    ) -> (Option<Value>, Option<Value>) {
        let mut dhcpv4 = None;
        let mut dhcpv6 = None;
        for sid in subnet_ids {
            if dhcpv4.is_some() && dhcpv6.is_some() {
                break;
            }
            if let Some(row) = rows.iter().find(|r| {
                r.get("external_ids")
                    .and_then(|m| ovsdb_map_get(m, "subnet_id"))
                    == Some(sid.as_str())
            }) {
                if let Some(uuid_val) = row.get("_uuid").cloned() {
                    let is_v6 = row
                        .get("cidr")
                        .and_then(|v| v.as_str())
                        .map(|c| c.contains(':'))
                        .unwrap_or(false);
                    if is_v6 {
                        if dhcpv6.is_none() {
                            dhcpv6 = Some(uuid_val);
                        }
                    } else if dhcpv4.is_none() {
                        dhcpv4 = Some(uuid_val);
                    }
                }
            }
        }
        (dhcpv4, dhcpv6)
    }

    async fn find_dhcp_options_uuids(
        &self,
        subnet_ids: &[String],
    ) -> (Option<Value>, Option<Value>) {
        if subnet_ids.is_empty() || !self.nb.is_configured() {
            return (None, None);
        }
        let Ok(rows) = self
            .nb
            .select(
                OVN_NB_DB,
                "DHCP_Options",
                vec![],
                Some(vec!["_uuid", "cidr", "external_ids"]),
            )
            .await
        else {
            return (None, None);
        };
        Self::match_dhcp_options_uuids(&rows, subnet_ids)
    }

    /// 1:1 with `ovn_client.py:_set_unset_virtual_port_type`: finds unbound or already-`virtual`
    /// LSPs on the same Logical_Switch matching `spec.allowed_address_pairs` and promotes them to
    /// `type="virtual"` with `options={virtual-ip, virtual-parents}`.
    async fn build_virtual_parent_ops(&self, spec: &OvnPortSpec) -> Vec<Value> {
        let mut ops = Vec::new();
        let ls_name = Self::ovn_ls_name(&spec.network_id);
        let all_lsps = self
            .nb
            .select(
                OVN_NB_DB,
                "Logical_Switch_Port",
                vec![],
                Some(vec!["name", "type", "addresses", "options", "external_ids"]),
            )
            .await
            .unwrap_or_default();
        for (aap_ip, _) in &spec.allowed_address_pairs {
            let vip = aap_ip.trim();
            if vip.is_empty() {
                continue;
            }
            for vlsp in &all_lsps {
                let Some(vname) = vlsp.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if vname == spec.port_id {
                    continue;
                }
                let ext = vlsp.get("external_ids");
                let same_net = ext
                    .and_then(|e| ovsdb_map_get(e, "neutron:network_name"))
                    == Some(ls_name.as_str());
                if !same_net {
                    continue;
                }
                let vtype = vlsp.get("type").and_then(Value::as_str).unwrap_or("");
                let host_id = ext
                    .and_then(|e| ovsdb_map_get(e, "neutron:host_id"))
                    .unwrap_or("");
                // Only promote ports that are already `virtual` or unbound (no host binding).
                if vtype != "virtual" && (!vtype.is_empty() || !host_id.is_empty()) {
                    continue;
                }
                let addrs_str = vlsp
                    .get("addresses")
                    .map(Value::to_string)
                    .unwrap_or_default();
                let cur_vip = vlsp
                    .get("options")
                    .and_then(|o| ovsdb_map_get(o, "virtual-ip"));
                let ip_token_match = addrs_str
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != ':')
                    .any(|tok| tok == vip);
                if cur_vip != Some(vip) && !ip_token_match {
                    continue;
                }
                let mut parents: Vec<String> = vlsp
                    .get("options")
                    .and_then(|o| ovsdb_map_get(o, "virtual-parents"))
                    .map(|s| {
                        s.split(',')
                            .map(str::trim)
                            .filter(|p| !p.is_empty())
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                if !parents.iter().any(|p| p == &spec.port_id) {
                    parents.push(spec.port_id.clone());
                }
                let parents_joined = parents.join(",");
                let mut new_opts = Self::ovsdb_map_to_btreemap(vlsp.get("options"));
                new_opts.insert("virtual-ip".to_string(), vip.to_string());
                new_opts.insert("virtual-parents".to_string(), parents_joined);
                let opt_pairs: Vec<(&str, &str)> = new_opts
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                ops.push(json!({
                    "op": "update",
                    "table": "Logical_Switch_Port",
                    "where": [["name", "==", vname]],
                    "row": {
                        "type": "virtual",
                        "options": ovsdb_map(&opt_pairs)
                    }
                }));
            }
        }
        ops
    }

    fn ovsdb_map_to_btreemap(val: Option<&Value>) -> std::collections::BTreeMap<String, String> {
        let mut m = std::collections::BTreeMap::new();
        let Some(arr) = val.and_then(Value::as_array) else {
            return m;
        };
        if arr.first().and_then(Value::as_str) != Some("map") {
            return m;
        }
        if let Some(pairs) = arr.get(1).and_then(Value::as_array) {
            for pair in pairs {
                if let Some(p) = pair.as_array()
                    && let (Some(k), Some(v)) = (p.first().and_then(Value::as_str), p.get(1).and_then(Value::as_str))
                {
                    m.insert(k.to_string(), v.to_string());
                }
            }
        }
        m
    }

    async fn build_remove_virtual_parent_ops(&self, port_id: &str, ls_name: &str) -> Vec<Value> {
        let empty = std::collections::HashSet::new();
        self.build_remove_stale_virtual_parent_ops(port_id, ls_name, &empty)
            .await
    }

    async fn build_remove_stale_virtual_parent_ops(
        &self,
        port_id: &str,
        ls_name: &str,
        keep_vips: &std::collections::HashSet<&str>,
    ) -> Vec<Value> {
        let mut ops = Vec::new();
        let vlsps = self
            .nb
            .select(
                OVN_NB_DB,
                "Logical_Switch_Port",
                vec![json!(["type", "==", "virtual"])],
                Some(vec!["name", "options", "external_ids"]),
            )
            .await
            .unwrap_or_default();
        for vlsp in &vlsps {
            let Some(vname) = vlsp.get("name").and_then(Value::as_str) else {
                continue;
            };
            let same_net = vlsp
                .get("external_ids")
                .and_then(|e| ovsdb_map_get(e, "neutron:network_name"))
                == Some(ls_name);
            if !same_net {
                continue;
            }
            let mut opts = Self::ovsdb_map_to_btreemap(vlsp.get("options"));
            let vip = opts.get("virtual-ip").cloned().unwrap_or_default();
            if keep_vips.contains(vip.as_str()) {
                continue;
            }
            let Some(parents_raw) = opts.get("virtual-parents").cloned() else {
                continue;
            };
            let parents: Vec<String> = parents_raw
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty() && *p != port_id)
                .map(ToOwned::to_owned)
                .collect();
            if parents.join(",") == parents_raw {
                continue;
            }
            let mut row = serde_json::Map::new();
            if parents.is_empty() {
                opts.remove("virtual-parents");
                opts.remove("virtual-ip");
                row.insert("type".into(), json!(""));
            } else {
                opts.insert("virtual-parents".into(), parents.join(","));
            }
            let opt_pairs: Vec<(&str, &str)> =
                opts.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            row.insert("options".into(), ovsdb_map(&opt_pairs));
            ops.push(json!({
                "op": "update",
                "table": "Logical_Switch_Port",
                "where": [["name", "==", vname]],
                "row": Value::Object(row)
            }));
        }
        ops
    }
}

#[async_trait]
impl OvnBackend for LiveOvnClient {
    async fn health_check(&self) -> Result<(), OvnError> {
        if self.nb.is_configured() {
            let _ = self.nb.select(OVN_NB_DB, "NB_Global", vec![], Some(vec!["nb_cfg"])).await?;
        }
        Ok(())
    }

    async fn sync_network_create(
        &self,
        network_id: &str,
        name: &str,
        network_type: Option<&str>,
        physical_network: Option<&str>,
        segmentation_id: Option<i32>,
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let ls_name = Self::ovn_ls_name(network_id);
        let mut ops = vec![json!({
            "op": "insert",
            "table": "Logical_Switch",
            "uuid-name": "ls_new",
            "row": {
                "name": ls_name,
                "external_ids": ovsdb_map(&[("neutron:network_name", name)])
            }
        })];

        if let (Some(ntype), Some(physnet)) = (network_type, physical_network) {
            if matches!(ntype, "flat" | "vlan") {
                let provnet_name = format!("provnet-{network_id}");
                let mut lsp_row = serde_json::Map::new();
                lsp_row.insert("name".into(), json!(provnet_name));
                lsp_row.insert("type".into(), json!("localnet"));
                lsp_row.insert("addresses".into(), ovsdb_set(vec![json!("unknown")]));
                lsp_row.insert("options".into(), ovsdb_map(&[("network_name", physnet)]));
                if ntype == "vlan" {
                    if let Some(tag) = segmentation_id {
                        lsp_row.insert("tag_request".into(), json!(tag));
                    }
                }
                ops.push(json!({
                    "op": "insert",
                    "table": "Logical_Switch_Port",
                    "uuid-name": "lsp_localnet",
                    "row": Value::Object(lsp_row)
                }));
                ops.push(json!({
                    "op": "mutate",
                    "table": "Logical_Switch",
                    "where": [["name", "==", ls_name]],
                    "mutations": [["ports", "insert", ["named-uuid", "lsp_localnet"]]]
                }));
            }
        }
        if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
            error!("OVN NB sync_network_create({network_id}) failed: {e}");
            return Err(e);
        }
        Ok(())
    }

    async fn sync_network_update(
        &self,
        network_id: &str,
        name: &str,
        revision_number: i64,
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let ops = Self::build_network_update_ops(network_id, name, revision_number);
        if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
            error!("OVN NB sync_network_update({network_id}) failed: {e}");
            return Err(e);
        }
        Ok(())
    }

    async fn sync_network_delete(&self, network_id: &str) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let ls_name = Self::ovn_ls_name(network_id);
        if let Err(e) = self
            .nb
            .transact(
                OVN_NB_DB,
                vec![json!({
                    "op": "delete",
                    "table": "Logical_Switch",
                    "where": [["name", "==", ls_name]]
                })],
            )
            .await
        {
            error!("OVN NB sync_network_delete({network_id}) failed: {e}");
            return Err(e);
        }
        Ok(())
    }

    async fn sync_port_create(&self, spec: &OvnPortSpec) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let ls_name = Self::ovn_ls_name(&spec.network_id);
        let addr_entry = if spec.ip_addresses.is_empty() {
            spec.mac_address.clone()
        } else {
            format!("{} {}", spec.mac_address, spec.ip_addresses.join(" "))
        };
        let port_sec = Self::build_port_security(spec);
        let mut options = Vec::new();
        if let Some(h) = spec.host_id.as_deref().filter(|s| !s.is_empty()) {
            options.push(("requested-chassis", h));
        }
        let mut row = serde_json::Map::new();
        row.insert("name".into(), json!(spec.port_id));
        if spec.device_owner == "network:distributed" {
            row.insert("type".into(), json!("localport"));
        }
        let mut addrs = vec![json!(addr_entry)];
        if !spec.port_security_enabled && !spec.device_owner.starts_with("network:") {
            addrs.push(json!("unknown"));
        }
        row.insert("enabled".into(), json!(spec.admin_state_up));
        row.insert("addresses".into(), ovsdb_set(addrs));
        row.insert("port_security".into(), port_sec);
        row.insert("options".into(), ovsdb_map(&options));
        row.insert("external_ids".into(), Self::build_port_external_ids(spec));
        if !spec.device_owner.starts_with("network:") {
            let (dhcpv4_uuid, dhcpv6_uuid) = self.find_dhcp_options_uuids(&spec.subnet_ids).await;
            if let Some(dhcp_uuid) = dhcpv4_uuid {
                row.insert("dhcpv4_options".into(), dhcp_uuid);
            }
            if let Some(dhcp_uuid) = dhcpv6_uuid {
                row.insert("dhcpv6_options".into(), dhcp_uuid);
            }
        }
        if let Some(parent) = &spec.parent_port_id {
            row.insert("parent_name".into(), json!(parent));
        }
        if let Some(tag) = spec.vlan_tag {
            row.insert("tag_request".into(), json!(tag));
        }

        let mut ops = vec![
            json!({
                "op": "insert",
                "table": "Logical_Switch_Port",
                "uuid-name": "lsp_new",
                "row": Value::Object(row)
            }),
            json!({
                "op": "mutate",
                "table": "Logical_Switch",
                "where": [["name", "==", ls_name]],
                "mutations": [["ports", "insert", ["named-uuid", "lsp_new"]]]
            }),
        ];
        // 1:1 with `ovn_client.py:698-699`: never add trusted `network:*` ports to `neutron_pg_drop`.
        let is_trusted = spec.device_owner.starts_with("network:");
        if !is_trusted && (spec.port_security_enabled || !spec.security_group_ids.is_empty()) {
            ops.push(json!({
                "op": "mutate",
                "table": "Port_Group",
                "where": [["name", "==", "neutron_pg_drop"]],
                "mutations": [["ports", "insert", ["named-uuid", "lsp_new"]]]
            }));
        }
        for sg_id in &spec.security_group_ids {
            ops.push(json!({
                "op": "mutate",
                "table": "Port_Group",
                "where": [["name", "==", Self::ovn_pg_name(sg_id)]],
                "mutations": [["ports", "insert", ["named-uuid", "lsp_new"]]]
            }));
        }
        // 1:1 with Python `ovn_client.py:685-690`: promote matching unbound VIP ports
        // on the same network to `type="virtual"` when created with allowed_address_pairs.
        if !spec.allowed_address_pairs.is_empty() {
            ops.extend(self.build_virtual_parent_ops(spec).await);
        }
        if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
            error!("OVN NB sync_port_create({}) failed: {e}", spec.port_id);
            return Err(e);
        }
        Ok(())
    }

    async fn sync_port_update(&self, spec: &OvnPortSpec) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let addr_entry = if spec.ip_addresses.is_empty() {
            spec.mac_address.clone()
        } else {
            format!("{} {}", spec.mac_address, spec.ip_addresses.join(" "))
        };
        let port_sec = Self::build_port_security(spec);
        let existing_lsp = self
            .nb
            .select(
                OVN_NB_DB,
                "Logical_Switch_Port",
                vec![json!(["name", "==", spec.port_id])],
                Some(vec!["_uuid", "type", "options"]),
            )
            .await
            .unwrap_or_default();
        let is_virtual = existing_lsp
            .first()
            .and_then(|r| r.get("type"))
            .and_then(Value::as_str)
            == Some("virtual");

        let mut row = serde_json::Map::new();
        let mut addrs = vec![json!(addr_entry)];
        if !spec.port_security_enabled && !spec.device_owner.starts_with("network:") {
            addrs.push(json!("unknown"));
        }
        row.insert("enabled".into(), json!(spec.admin_state_up));
        row.insert("addresses".into(), ovsdb_set(addrs));
        row.insert("port_security".into(), port_sec);
        if !is_virtual {
            let mut options = Vec::new();
            if let Some(h) = spec.host_id.as_deref().filter(|s| !s.is_empty()) {
                options.push(("requested-chassis", h));
            }
            row.insert("options".into(), ovsdb_map(&options));
        }
        row.insert("external_ids".into(), Self::build_port_external_ids(spec));
        if !spec.device_owner.starts_with("network:") {
            let (dhcpv4_uuid, dhcpv6_uuid) = self.find_dhcp_options_uuids(&spec.subnet_ids).await;
            if let Some(dhcp_uuid) = dhcpv4_uuid {
                row.insert("dhcpv4_options".into(), dhcp_uuid);
            }
            if let Some(dhcp_uuid) = dhcpv6_uuid {
                row.insert("dhcpv6_options".into(), dhcp_uuid);
            }
        }

        let mut ops = vec![json!({
            "op": "update",
            "table": "Logical_Switch_Port",
            "where": [["name", "==", spec.port_id]],
            "row": Value::Object(row)
        })];

        // 1:1 with Python `ovn_client.py:_set_unset_virtual_port_type`:
        // update virtual-parents (preserving existing LSP options), and remove `port_id`
        // from any virtual port whose VIP is no longer in `spec.allowed_address_pairs`.
        if !is_virtual {
            let ls_name = Self::ovn_ls_name(&spec.network_id);
            ops.extend(self.build_virtual_parent_ops(spec).await);
            let active_aaps: std::collections::HashSet<&str> = spec
                .allowed_address_pairs
                .iter()
                .map(|(ip, _)| ip.trim())
                .filter(|s| !s.is_empty())
                .collect();
            ops.extend(
                self.build_remove_stale_virtual_parent_ops(&spec.port_id, &ls_name, &active_aaps)
                    .await,
            );
        }

        // Sync Port_Group memberships for security groups
        let lsp_rows = existing_lsp;
        if let Some(lsp_uuid) = lsp_rows.first().and_then(|r| r.get("_uuid")).cloned() {
            let desired_pgs: std::collections::HashSet<String> = spec
                .security_group_ids
                .iter()
                .map(|sg_id| Self::ovn_pg_name(sg_id))
                .collect();
            let pg_rows = self
                .nb
                .select(OVN_NB_DB, "Port_Group", vec![], Some(vec!["name", "ports"]))
                .await
                .unwrap_or_default();
            for pg in &pg_rows {
                let Some(pg_name) = pg.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                if !pg_name.starts_with("pg_") {
                    continue;
                }
                let contains_port = match pg.get("ports") {
                    Some(v) if v == &lsp_uuid => true,
                    Some(Value::Array(arr)) if arr.len() == 2 && arr[0] == "set" => arr[1]
                        .as_array()
                        .map(|items| items.iter().any(|item| item == &lsp_uuid))
                        .unwrap_or(false),
                    _ => false,
                };
                if contains_port && !desired_pgs.contains(pg_name) {
                    ops.push(json!({
                        "op": "mutate",
                        "table": "Port_Group",
                        "where": [["name", "==", pg_name]],
                        "mutations": [["ports", "delete", lsp_uuid.clone()]]
                    }));
                }
            }
            for pg_name in &desired_pgs {
                ops.push(json!({
                    "op": "mutate",
                    "table": "Port_Group",
                    "where": [["name", "==", pg_name]],
                    "mutations": [["ports", "insert", lsp_uuid.clone()]]
                }));
            }
            // Keep `neutron_pg_drop` membership 1:1 with upstream ML2/OVN (`ovn_client.py`):
            // any port with port security enabled / security groups MUST join `neutron_pg_drop`
            // so traffic not explicitly permitted by a SG `allow-related` ACL is dropped.
            let drop_op = if spec.port_security_enabled || !spec.security_group_ids.is_empty() {
                "insert"
            } else {
                "delete"
            };
            ops.push(json!({
                "op": "mutate",
                "table": "Port_Group",
                "where": [["name", "==", "neutron_pg_drop"]],
                "mutations": [["ports", drop_op, lsp_uuid.clone()]]
            }));
        }

        if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
            error!("OVN NB sync_port_update({}) failed: {e}", spec.port_id);
            return Err(e);
        }
        Ok(())
    }

    async fn sync_port_delete(&self, port_id: &str, network_id: &str) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let rows = self
            .nb
            .select(
                OVN_NB_DB,
                "Logical_Switch_Port",
                vec![json!(["name", "==", port_id])],
                Some(vec!["_uuid"]),
            )
            .await?;
        let Some(uuid_val) = rows.first().and_then(|r| r.get("_uuid")).cloned() else {
            return Ok(());
        };
        let ls_name = Self::ovn_ls_name(network_id);
        let mut ops = self.build_remove_virtual_parent_ops(port_id, &ls_name).await;
        ops.push(json!({
            "op": "mutate",
            "table": "Logical_Switch",
            "where": [["name", "==", ls_name]],
            "mutations": [["ports", "delete", uuid_val]]
        }));
        ops.push(json!({
            "op": "delete",
            "table": "Logical_Switch_Port",
            "where": [["name", "==", port_id]]
        }));
        if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
            error!("OVN NB sync_port_delete({port_id}) failed: {e}");
            return Err(e);
        }
        Ok(())
    }

    async fn sync_sg_create(&self, sg_id: &str, name: &str) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        if let Err(e) = self
            .nb
            .transact(
                OVN_NB_DB,
                vec![json!({
                    "op": "insert",
                    "table": "Port_Group",
                    "row": {
                        "name": Self::ovn_pg_name(sg_id),
                        "external_ids": ovsdb_map(&[("neutron:security_group_id", sg_id), ("neutron:security_group_name", name)])
                    }
                })],
            )
            .await
        {
            error!("OVN NB sync_sg_create({sg_id}) failed: {e}");
            return Err(e);
        }
        Ok(())
    }

    async fn sync_sg_delete(&self, sg_id: &str) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        if let Err(e) = self
            .nb
            .transact(
                OVN_NB_DB,
                vec![json!({
                    "op": "delete",
                    "table": "Port_Group",
                    "where": [["name", "==", Self::ovn_pg_name(sg_id)]]
                })],
            )
            .await
        {
            error!("OVN NB sync_sg_delete({sg_id}) failed: {e}");
            return Err(e);
        }
        Ok(())
    }

    async fn sync_sg_rule_create(&self, spec: &OvnSgRuleSpec) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let pg = Self::ovn_pg_name(&spec.sg_id);
        let direction = if spec.direction == "ingress" {
            "to-lport"
        } else {
            "from-lport"
        };
        let match_expr = Self::build_sg_rule_acl_match(spec);
        let action = if spec.stateful {
            "allow-related"
        } else {
            "allow-stateless"
        };
        let existing = self
            .nb
            .select(
                OVN_NB_DB,
                "ACL",
                vec![
                    json!(["direction", "==", direction]),
                    json!(["priority", "==", 1002]),
                    json!(["match", "==", match_expr]),
                ],
                Some(vec!["_uuid", "action"]),
            )
            .await
            .unwrap_or_default();
        let pg_rows = self
            .nb
            .select(
                OVN_NB_DB,
                "Port_Group",
                vec![json!(["name", "==", pg])],
                Some(vec!["acls"]),
            )
            .await
            .unwrap_or_default();
        let pg_acl_str = pg_rows.first().and_then(|r| r.get("acls")).map(Value::to_string).unwrap_or_default();
        let already_attached = existing.iter().any(|r| {
            r.get("_uuid")
                .and_then(|u| u.get(1).and_then(Value::as_str))
                .is_some_and(|uuid| pg_acl_str.contains(uuid))
                && r.get("action").and_then(Value::as_str) == Some(action)
        });
        // 1:1 with `pg_acl_add(..., may_exist=True)`: never insert duplicate ACL rows on the Port_Group.
        if already_attached {
            return Ok(());
        }
        if let Err(e) = self
            .nb
            .transact(
                OVN_NB_DB,
                vec![
                    json!({
                        "op": "insert",
                        "table": "ACL",
                        "uuid-name": "acl_new",
                        "row": {
                            "direction": direction,
                            "priority": 1002,
                            "match": match_expr,
                            "action": action,
                            "external_ids": ovsdb_map(&[("neutron:security_group_rule_id", &spec.rule_id)])
                        }
                    }),
                    json!({
                        "op": "mutate",
                        "table": "Port_Group",
                        "where": [["name", "==", pg]],
                        "mutations": [["acls", "insert", ["named-uuid", "acl_new"]]]
                    }),
                ],
            )
            .await
        {
            error!("OVN NB sync_sg_rule_create({}) failed: {e}", spec.rule_id);
            return Err(e);
        }
        Ok(())
    }

    async fn sync_sg_rule_delete(&self, rule_id: &str, sg_id: &str) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let acls = self
            .nb
            .select(OVN_NB_DB, "ACL", vec![], Some(vec!["_uuid", "external_ids"]))
            .await?;
        let matches: Vec<Value> = acls
            .into_iter()
            .filter(|r| {
                r.get("external_ids")
                    .and_then(|m| ovsdb_map_get(m, "neutron:security_group_rule_id"))
                    == Some(rule_id)
            })
            .filter_map(|r| r.get("_uuid").cloned())
            .collect();
        if !matches.is_empty() {
            let mut ops = Vec::with_capacity(matches.len() * 2);
            let pg = Self::ovn_pg_name(sg_id);
            for uuid_val in matches {
                ops.push(json!({
                    "op": "mutate",
                    "table": "Port_Group",
                    "where": [["name", "==", pg]],
                    "mutations": [["acls", "delete", uuid_val]]
                }));
                ops.push(json!({
                    "op": "delete",
                    "table": "ACL",
                    "where": [["_uuid", "==", uuid_val]]
                }));
            }
            if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
                error!("OVN NB sync_sg_rule_delete({rule_id}) failed: {e}");
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_router_create(&self, router_id: &str, name: &str) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        if let Err(e) = self
            .nb
            .transact(
                OVN_NB_DB,
                vec![json!({
                    "op": "insert",
                    "table": "Logical_Router",
                    "row": {
                        "name": Self::ovn_lr_name(router_id),
                        "external_ids": ovsdb_map(&[("neutron:router_name", name)])
                    }
                })],
            )
            .await
        {
            error!("OVN NB sync_router_create({router_id}) failed: {e}");
            return Err(e);
        }
        Ok(())
    }

    async fn sync_router_delete(&self, router_id: &str) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        if let Err(e) = self
            .nb
            .transact(
                OVN_NB_DB,
                vec![json!({
                    "op": "delete",
                    "table": "Logical_Router",
                    "where": [["name", "==", Self::ovn_lr_name(router_id)]]
                })],
            )
            .await
        {
            error!("OVN NB sync_router_delete({router_id}) failed: {e}");
            return Err(e);
        }
        Ok(())
    }

    async fn sync_router_interface_add(
        &self,
        spec: &OvnRouterInterfaceSpec,
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let ops = Self::build_router_interface_add_ops(spec);
        if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
            error!(
                "OVN NB sync_router_interface_add({}, {}) failed: {e}",
                spec.router_id, spec.port_id
            );
            return Err(e);
        }
        Ok(())
    }

    async fn sync_router_interface_remove(
        &self,
        router_id: &str,
        port_id: &str,
        network_id: &str,
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let lr_name = Self::ovn_lr_name(router_id);
        let ls_name = Self::ovn_ls_name(network_id);
        let lrp_name = Self::ovn_lrp_name(port_id);
        let mut ops = Vec::new();

        let lrp_rows = self
            .nb
            .select(
                OVN_NB_DB,
                "Logical_Router_Port",
                vec![json!(["name", "==", lrp_name])],
                Some(vec!["_uuid"]),
            )
            .await
            .unwrap_or_default();
        if let Some(uuid_val) = lrp_rows.first().and_then(|r| r.get("_uuid")).cloned() {
            ops.push(json!({
                "op": "mutate",
                "table": "Logical_Router",
                "where": [["name", "==", lr_name]],
                "mutations": [["ports", "delete", uuid_val.clone()]]
            }));
            ops.push(json!({
                "op": "delete",
                "table": "Logical_Router_Port",
                "where": [["_uuid", "==", uuid_val]]
            }));
        }

        let lsp_rows = self
            .nb
            .select(
                OVN_NB_DB,
                "Logical_Switch_Port",
                vec![json!(["name", "==", port_id])],
                Some(vec!["_uuid"]),
            )
            .await
            .unwrap_or_default();
        if let Some(uuid_val) = lsp_rows.first().and_then(|r| r.get("_uuid")).cloned() {
            ops.push(json!({
                "op": "mutate",
                "table": "Logical_Switch",
                "where": [["name", "==", ls_name]],
                "mutations": [["ports", "delete", uuid_val.clone()]]
            }));
            ops.push(json!({
                "op": "delete",
                "table": "Logical_Switch_Port",
                "where": [["_uuid", "==", uuid_val]]
            }));
        }

        if !ops.is_empty() {
            if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
                error!("OVN NB sync_router_interface_remove({router_id}, {port_id}) failed: {e}");
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_router_gateway_set(&self, spec: &OvnRouterGatewaySpec) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let mut resolved = spec.clone();
        if resolved.gateway_chassis_names.is_empty() && self.sb.is_configured() {
            let chassis_rows = self
                .sb
                .select(
                    OVN_SB_DB,
                    "Chassis",
                    vec![],
                    Some(vec!["name", "other_config"]),
                )
                .await
                .unwrap_or_default();
            resolved.gateway_chassis_names = Self::select_gateway_chassis_names(&chassis_rows);
        }
        let ops = Self::build_router_gateway_set_ops(&resolved);
        if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
            error!(
                "OVN NB sync_router_gateway_set({}, {}) failed: {e}",
                resolved.router_id, resolved.port_id
            );
            return Err(e);
        }
        Ok(())
    }

    async fn sync_router_gateway_clear(
        &self,
        router_id: &str,
        gw_port_id: Option<&str>,
        gw_network_id: Option<&str>,
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let lr_name = Self::ovn_lr_name(router_id);
        let mut ops = Vec::new();

        // Delete auto-managed default routes for this router's external gateway
        let sr_rows = self
            .nb
            .select(
                OVN_NB_DB,
                "Logical_Router_Static_Route",
                vec![],
                Some(vec!["_uuid", "external_ids"]),
            )
            .await
            .unwrap_or_default();
        for row in sr_rows {
            let owned = row
                .get("external_ids")
                .and_then(|m| ovsdb_map_get(m, "neutron:router_name"))
                == Some(lr_name.as_str());
            let is_ext_gw = row
                .get("external_ids")
                .and_then(|m| ovsdb_map_get(m, "neutron:is_ext_gw"))
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if owned && is_ext_gw && let Some(uuid_val) = row.get("_uuid").cloned() {
                ops.push(json!({
                    "op": "mutate",
                    "table": "Logical_Router",
                    "where": [["name", "==", lr_name]],
                    "mutations": [["static_routes", "delete", uuid_val.clone()]]
                }));
                ops.push(json!({
                    "op": "delete",
                    "table": "Logical_Router_Static_Route",
                    "where": [["_uuid", "==", uuid_val]]
                }));
            }
        }

        let nat_rows = self
            .nb
            .select(
                OVN_NB_DB,
                "NAT",
                vec![json!(["type", "==", "snat"])],
                Some(vec!["_uuid", "external_ids"]),
            )
            .await
            .unwrap_or_default();
        for row in nat_rows {
            let owned = row
                .get("external_ids")
                .and_then(|m| ovsdb_map_get(m, "neutron:router_name"))
                == Some(lr_name.as_str());
            if owned && let Some(uuid_val) = row.get("_uuid").cloned() {
                ops.push(json!({
                    "op": "mutate",
                    "table": "Logical_Router",
                    "where": [["name", "==", lr_name]],
                    "mutations": [["nat", "delete", uuid_val.clone()]]
                }));
                ops.push(json!({
                    "op": "delete",
                    "table": "NAT",
                    "where": [["_uuid", "==", uuid_val]]
                }));
            }
        }

        if let Some(port_id) = gw_port_id {
            let lrp_name = Self::ovn_lrp_name(port_id);
            let lrp_rows = self
                .nb
                .select(
                    OVN_NB_DB,
                    "Logical_Router_Port",
                    vec![json!(["name", "==", lrp_name])],
                    Some(vec!["_uuid", "gateway_chassis"]),
                )
                .await
                .unwrap_or_default();
            if let Some(uuid_val) = lrp_rows.first().and_then(|r| r.get("_uuid")).cloned() {
                ops.push(json!({
                    "op": "mutate",
                    "table": "Logical_Router",
                    "where": [["name", "==", lr_name]],
                    "mutations": [["ports", "delete", uuid_val.clone()]]
                }));
                ops.push(json!({
                    "op": "delete",
                    "table": "Logical_Router_Port",
                    "where": [["_uuid", "==", uuid_val]]
                }));
            }
            // Delete Gateway_Chassis rows belonging to this gateway LRP
            let gwc_prefix = format!("{lrp_name}_");
            let gwc_rows = self
                .nb
                .select(
                    OVN_NB_DB,
                    "Gateway_Chassis",
                    vec![],
                    Some(vec!["_uuid", "name"]),
                )
                .await
                .unwrap_or_default();
            for row in gwc_rows {
                let matches = row
                    .get("name")
                    .and_then(Value::as_str)
                    .map(|n| n.starts_with(&gwc_prefix))
                    .unwrap_or(false);
                if matches && let Some(gwc_uuid) = row.get("_uuid").cloned() {
                    ops.push(json!({
                        "op": "delete",
                        "table": "Gateway_Chassis",
                        "where": [["_uuid", "==", gwc_uuid]]
                    }));
                }
            }

            if let Some(net_id) = gw_network_id {
                let ls_name = Self::ovn_ls_name(net_id);
                let lsp_rows = self
                    .nb
                    .select(
                        OVN_NB_DB,
                        "Logical_Switch_Port",
                        vec![json!(["name", "==", port_id])],
                        Some(vec!["_uuid"]),
                    )
                    .await
                    .unwrap_or_default();
                if let Some(uuid_val) = lsp_rows.first().and_then(|r| r.get("_uuid")).cloned() {
                    ops.push(json!({
                        "op": "mutate",
                        "table": "Logical_Switch",
                        "where": [["name", "==", ls_name]],
                        "mutations": [["ports", "delete", uuid_val.clone()]]
                    }));
                    ops.push(json!({
                        "op": "delete",
                        "table": "Logical_Switch_Port",
                        "where": [["_uuid", "==", uuid_val]]
                    }));
                }
            }
        }

        if !ops.is_empty() {
            if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
                error!("OVN NB sync_router_gateway_clear({router_id}) failed: {e}");
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_router_static_routes(
        &self,
        router_id: &str,
        routes: &[OvnStaticRouteSpec],
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let existing_rows = self
            .nb
            .select(
                OVN_NB_DB,
                "Logical_Router_Static_Route",
                vec![],
                Some(vec!["_uuid", "ip_prefix", "nexthop", "external_ids"]),
            )
            .await?;
        let ops = Self::build_static_route_ops(router_id, &existing_rows, routes);
        if !ops.is_empty() {
            if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
                error!("OVN NB sync_router_static_routes({router_id}) failed: {e}");
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_router_snat_add(
        &self,
        router_id: &str,
        external_ip: &str,
        logical_ip: &str,
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let lr_name = Self::ovn_lr_name(router_id);
        let existing = self
            .nb
            .select(
                OVN_NB_DB,
                "NAT",
                vec![json!(["type", "==", "snat"])],
                Some(vec!["_uuid", "external_ip", "logical_ip", "external_ids"]),
            )
            .await?;
        let already_exists = existing.iter().any(|row| {
            let owned = row
                .get("external_ids")
                .and_then(|m| ovsdb_map_get(m, "neutron:router_name"))
                == Some(lr_name.as_str());
            owned
                && row.get("external_ip").and_then(Value::as_str) == Some(external_ip)
                && row.get("logical_ip").and_then(Value::as_str) == Some(logical_ip)
        });
        if already_exists {
            return Ok(());
        }
        let ops = Self::build_snat_add_ops(router_id, external_ip, logical_ip);
        if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
            error!("OVN NB sync_router_snat_add({router_id}, {logical_ip}) failed: {e}");
            return Err(e);
        }
        Ok(())
    }

    async fn sync_router_snat_remove(
        &self,
        router_id: &str,
        logical_ip: &str,
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let existing = self
            .nb
            .select(
                OVN_NB_DB,
                "NAT",
                vec![json!(["type", "==", "snat"])],
                Some(vec!["_uuid", "logical_ip", "external_ids"]),
            )
            .await?;
        let ops = Self::build_snat_remove_ops(router_id, &existing, logical_ip);
        if !ops.is_empty() {
            if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
                error!("OVN NB sync_router_snat_remove({router_id}, {logical_ip}) failed: {e}");
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_router_gateway_options(
        &self,
        gw_port_id: &str,
        gateway_mtu: Option<i32>,
        reside_on_redirect_chassis: bool,
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let ops = Self::build_router_gateway_options_ops(
            gw_port_id,
            gateway_mtu,
            reside_on_redirect_chassis,
        );
        if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
            error!("OVN NB sync_router_gateway_options({gw_port_id}) failed: {e}");
            return Err(e);
        }
        Ok(())
    }

    async fn sync_floatingip_associate(&self, spec: &OvnFloatingIpSpec) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let lr_name = Self::ovn_lr_name(&spec.router_id);
        let rev = spec.revision_number.to_string();
        let mut ext_ids: Vec<(&str, &str)> = vec![
            ("neutron:fip_id", &spec.fip_id),
            ("neutron:fip_network_id", &spec.network_id),
            ("neutron:fip_port_id", &spec.port_id),
            ("neutron:revision_number", &rev),
            ("neutron:router_name", &lr_name),
        ];
        if let Some(mac) = spec.external_mac.as_deref() {
            ext_ids.push(("neutron:fip_external_mac", mac));
        }
        let mut row = json!({
            "type": "dnat_and_snat",
            "external_ip": spec.floating_ip,
            "logical_ip": spec.fixed_ip,
            "logical_port": spec.port_id,
            "options": ovsdb_map(&[("stateless", "false")]),
            "external_ids": ovsdb_map(&ext_ids)
        });
        if let Some(mac) = spec.external_mac.as_deref()
            && let Some(obj) = row.as_object_mut()
        {
            obj.insert("external_mac".to_string(), json!(mac));
        }
        if let Err(e) = self
            .nb
            .transact(
                OVN_NB_DB,
                vec![
                    json!({
                        "op": "insert",
                        "table": "NAT",
                        "uuid-name": "nat_fip",
                        "row": row
                    }),
                    json!({
                        "op": "mutate",
                        "table": "Logical_Router",
                        "where": [["name", "==", lr_name]],
                        "mutations": [["nat", "insert", ["named-uuid", "nat_fip"]]]
                    }),
                ],
            )
            .await
        {
            error!("OVN NB sync_floatingip_associate({}) failed: {e}", spec.fip_id);
            return Err(e);
        }
        Ok(())
    }

    async fn sync_floatingip_disassociate(
        &self,
        router_id: &str,
        floating_ip: &str,
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let rows = self
            .nb
            .select(
                OVN_NB_DB,
                "NAT",
                vec![
                    json!(["type", "==", "dnat_and_snat"]),
                    json!(["external_ip", "==", floating_ip]),
                ],
                Some(vec!["_uuid"]),
            )
            .await?;
        if let Some(uuid_val) = rows.first().and_then(|r| r.get("_uuid")).cloned() {
            if let Err(e) = self
                .nb
                .transact(
                    OVN_NB_DB,
                    vec![
                        json!({
                            "op": "mutate",
                            "table": "Logical_Router",
                            "where": [["name", "==", Self::ovn_lr_name(router_id)]],
                            "mutations": [["nat", "delete", uuid_val]]
                        }),
                        json!({
                            "op": "delete",
                            "table": "NAT",
                            "where": [["_uuid", "==", uuid_val]]
                        }),
                    ],
                )
                .await
            {
                error!("OVN NB sync_floatingip_disassociate({floating_ip}) failed: {e}");
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_address_group_upsert(
        &self,
        group_id: &str,
        addresses: &[String],
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let (v6, v4): (Vec<&String>, Vec<&String>) = addresses.iter().partition(|a| a.contains(':'));
        for (ip_ver, subset) in [("ip4", v4), ("ip6", v6)] {
            let name = Self::ovn_ag_addrset_name(group_id, ip_ver);
            let addrs: Vec<Value> = subset.into_iter().map(|a| json!(a)).collect();
            let existing = self
                .nb
                .select(
                    OVN_NB_DB,
                    "Address_Set",
                    vec![json!(["name", "==", name])],
                    Some(vec!["_uuid"]),
                )
                .await?;
            let op = if existing.is_empty() {
                json!({
                    "op": "insert",
                    "table": "Address_Set",
                    "row": { "name": name, "addresses": ovsdb_set(addrs) }
                })
            } else {
                json!({
                    "op": "update",
                    "table": "Address_Set",
                    "where": [["name", "==", name]],
                    "row": { "addresses": ovsdb_set(addrs) }
                })
            };
            if let Err(e) = self.nb.transact(OVN_NB_DB, vec![op]).await {
                error!("OVN NB sync_address_group_upsert({group_id}, {ip_ver}) failed: {e}");
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_address_group_delete(&self, group_id: &str) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let ops = vec![
            json!({
                "op": "delete",
                "table": "Address_Set",
                "where": [["name", "==", Self::ovn_ag_addrset_name(group_id, "ip4")]]
            }),
            json!({
                "op": "delete",
                "table": "Address_Set",
                "where": [["name", "==", Self::ovn_ag_addrset_name(group_id, "ip6")]]
            }),
        ];
        if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
            error!("OVN NB sync_address_group_delete({group_id}) failed: {e}");
            return Err(e);
        }
        Ok(())
    }

    async fn sync_subnet_dhcp(&self, spec: &OvnSubnetDhcpSpec) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let dhcp_col = if spec.ip_version == 6 {
            "dhcpv6_options"
        } else {
            "dhcpv4_options"
        };

        let existing_rows = self
            .nb
            .select(
                OVN_NB_DB,
                "DHCP_Options",
                vec![],
                Some(vec!["_uuid", "cidr", "options", "external_ids"]),
            )
            .await
            .unwrap_or_default();

        let existing = existing_rows.iter().find(|r| {
            r.get("external_ids")
                .and_then(|m| ovsdb_map_get(m, "subnet_id"))
                == Some(spec.subnet_id.as_str())
        });

        if !spec.enable_dhcp {
            let mut ops = Vec::new();
            for pid in &spec.port_ids {
                ops.push(json!({
                    "op": "update",
                    "table": "Logical_Switch_Port",
                    "where": [["name", "==", pid]],
                    "row": { dhcp_col: ovsdb_set(vec![]) }
                }));
            }
            if let Some(row) = existing
                && let Some(uuid_val) = row.get("_uuid")
            {
                ops.push(json!({
                    "op": "delete",
                    "table": "DHCP_Options",
                    "where": [["_uuid", "==", uuid_val.clone()]]
                }));
            }
            if !ops.is_empty() {
                let _ = self.nb.transact(OVN_NB_DB, ops).await;
            }
            return Ok(());
        }

        // Preserve existing server_mac if updating; otherwise derive deterministic fa:16:3e:XX:XX:XX
        let existing_mac = existing
            .and_then(|r| r.get("options"))
            .and_then(|m| ovsdb_map_get(m, "server_mac"))
            .map(String::from);
        let server_mac = existing_mac.unwrap_or_else(|| {
            let bytes = spec.subnet_id.as_bytes();
            let b0 = bytes.first().copied().unwrap_or(0x01);
            let b1 = bytes.get(1).copied().unwrap_or(0x02);
            let b2 = bytes.get(2).copied().unwrap_or(0x03);
            format!("fa:16:3e:{b0:02x}:{b1:02x}:{b2:02x}")
        });

        let mut opts: Vec<(String, String)> = vec![("server_mac".to_string(), server_mac)];
        if spec.ip_version != 6 {
            opts.push(("lease_time".to_string(), "43200".to_string()));
            if let Some(mtu) = spec.mtu {
                opts.push(("mtu".to_string(), mtu.to_string()));
            }
            let gw = spec
                .gateway_ip
                .as_deref()
                .filter(|g| !g.trim().is_empty());
            if let Some(gw_ip) = gw {
                opts.push(("router".to_string(), gw_ip.to_string()));
                opts.push(("server_id".to_string(), gw_ip.to_string()));
            } else if let Some(base) = spec.cidr.split('/').next() {
                let mut parts: Vec<&str> = base.split('.').collect();
                if parts.len() == 4 {
                    parts[3] = "1";
                    opts.push(("server_id".to_string(), parts.join(".")));
                }
            }
            if !spec.dns_nameservers.is_empty() {
                opts.push((
                    "dns_server".to_string(),
                    format!("{{{}}}", spec.dns_nameservers.join(",")),
                ));
            }
            if let Some(csr) = Self::build_dhcp_classless_static_routes(
                gw,
                spec.metadata_ip.as_deref(),
                &spec.host_routes,
            ) {
                opts.push(("classless_static_route".to_string(), csr));
            }
        }

        let ext_ids: Vec<(String, String)> = vec![
            ("subnet_id".to_string(), spec.subnet_id.clone()),
            ("neutron:network_id".to_string(), spec.network_id.clone()),
            (
                "neutron:revision_number".to_string(),
                spec.revision_number.to_string(),
            ),
        ];

        let opts_ref: Vec<(&str, &str)> = opts.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let ext_ids_ref: Vec<(&str, &str)> = ext_ids.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

        let mut ops = Vec::new();
        let dhcp_ref = if let Some(row) = existing
            && let Some(uuid_val) = row.get("_uuid")
        {
            ops.push(json!({
                "op": "update",
                "table": "DHCP_Options",
                "where": [["_uuid", "==", uuid_val.clone()]],
                "row": {
                    "cidr": spec.cidr,
                    "options": ovsdb_map(&opts_ref),
                    "external_ids": ovsdb_map(&ext_ids_ref)
                }
            }));
            uuid_val.clone()
        } else {
            ops.push(json!({
                "op": "insert",
                "table": "DHCP_Options",
                "uuid-name": "dhcp_new",
                "row": {
                    "cidr": spec.cidr,
                    "options": ovsdb_map(&opts_ref),
                    "external_ids": ovsdb_map(&ext_ids_ref)
                }
            }));
            json!(["named-uuid", "dhcp_new"])
        };

        for pid in &spec.port_ids {
            ops.push(json!({
                "op": "update",
                "table": "Logical_Switch_Port",
                "where": [["name", "==", pid]],
                "row": { dhcp_col: ovsdb_set(vec![dhcp_ref.clone()]) }
            }));
        }

        if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
            error!("OVN sync_subnet_dhcp failed for {}: {e}", spec.subnet_id);
            return Err(e);
        }
        Ok(())
    }

    async fn sync_subnet_dhcp_delete(&self, subnet_id: &str) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let existing_rows = self
            .nb
            .select(
                OVN_NB_DB,
                "DHCP_Options",
                vec![],
                Some(vec!["_uuid", "external_ids"]),
            )
            .await?;
        if let Some(row) = existing_rows.iter().find(|r| {
            r.get("external_ids")
                .and_then(|m| ovsdb_map_get(m, "subnet_id"))
                == Some(subnet_id)
        }) && let Some(uuid_val) = row.get("_uuid")
        {
            if let Err(e) = self
                .nb
                .transact(
                    OVN_NB_DB,
                    vec![json!({
                        "op": "delete",
                        "table": "DHCP_Options",
                        "where": [["_uuid", "==", uuid_val.clone()]]
                    })],
                )
                .await
            {
                error!("OVN NB sync_subnet_dhcp_delete({subnet_id}) failed: {e}");
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_port_qos(&self, spec: &OvnPortQosSpec) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let lsp_rows = self
            .nb
            .select(
                OVN_NB_DB,
                "Logical_Switch_Port",
                vec![json!(["name", "==", spec.port_id])],
                Some(vec!["_uuid", "type", "options"]),
            )
            .await?;
        let Some(lsp) = lsp_rows.first() else {
            return Ok(());
        };
        if lsp.get("type").and_then(Value::as_str) == Some("external") {
            return Ok(());
        }
        let existing_options = lsp
            .get("options")
            .cloned()
            .unwrap_or_else(|| ovsdb_map(&[]));
        let existing_qos = self
            .nb
            .select(
                OVN_NB_DB,
                "QoS",
                vec![],
                Some(vec!["_uuid", "external_ids"]),
            )
            .await?;
        let ops = build_port_qos_sync_ops(spec, &existing_qos, &existing_options)?;
        if !ops.is_empty() {
            if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
                error!("OVN NB sync_port_qos({}) failed: {e}", spec.port_id);
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_fip_qos(&self, spec: &OvnFipQosSpec) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let existing_qos = self
            .nb
            .select(
                OVN_NB_DB,
                "QoS",
                vec![],
                Some(vec!["_uuid", "external_ids"]),
            )
            .await?;
        let ops = build_fip_qos_sync_ops(spec, &existing_qos)?;
        if !ops.is_empty() {
            if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
                error!("OVN NB sync_fip_qos({}) failed: {e}", spec.fip_id);
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_router_gw_qos(&self, spec: &OvnRouterGwQosSpec) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let existing_qos = self
            .nb
            .select(
                OVN_NB_DB,
                "QoS",
                vec![],
                Some(vec!["_uuid", "external_ids"]),
            )
            .await?;
        let ops = build_router_gw_qos_sync_ops(spec, &existing_qos)?;
        if !ops.is_empty() {
            if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
                error!("OVN NB sync_router_gw_qos({}) failed: {e}", spec.router_id);
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_port_forwarding_upsert(
        &self,
        spec: &OvnPortForwardingSpec,
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let existing_lbs = self
            .nb
            .select(
                OVN_NB_DB,
                "Load_Balancer",
                vec![],
                Some(vec!["_uuid", "name", "vips", "protocol", "external_ids"]),
            )
            .await?;
        let rtr_name = Self::ovn_lr_name(&spec.router_id);
        let lrp_rows = self
            .nb
            .select(
                OVN_NB_DB,
                "Logical_Router_Port",
                vec![],
                Some(vec!["name", "gateway_chassis", "external_ids"]),
            )
            .await?;
        let router_ls_names: Vec<String> = lrp_rows
            .iter()
            .filter(|r| {
                r.get("external_ids")
                    .and_then(|m| ovsdb_map_get(m, "neutron:router_name"))
                    == Some(rtr_name.as_str())
                    && r.get("external_ids")
                        .and_then(|m| ovsdb_map_get(m, "neutron:is_ext_gw"))
                        .map(|v| !v.eq_ignore_ascii_case("true"))
                        .unwrap_or(true)
            })
            .filter_map(|r| {
                r.get("external_ids")
                    .and_then(|m| ovsdb_map_get(m, "neutron:network_name"))
                    .map(String::from)
            })
            .collect();
        let ops = build_port_forwarding_upsert_ops(spec, &existing_lbs, &router_ls_names)?;
        if !ops.is_empty() {
            if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
                error!(
                    "OVN NB sync_port_forwarding_upsert({}) failed: {e}",
                    spec.pf_id
                );
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_port_forwarding_delete(
        &self,
        spec: &OvnPortForwardingSpec,
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() {
            return Ok(());
        }
        let existing_lbs = self
            .nb
            .select(
                OVN_NB_DB,
                "Load_Balancer",
                vec![],
                Some(vec!["_uuid", "name", "vips", "protocol", "external_ids"]),
            )
            .await?;
        let rtr_name = Self::ovn_lr_name(&spec.router_id);
        let lrp_rows = self
            .nb
            .select(
                OVN_NB_DB,
                "Logical_Router_Port",
                vec![],
                Some(vec!["name", "external_ids"]),
            )
            .await?;
        let router_ls_names: Vec<String> = lrp_rows
            .iter()
            .filter(|r| {
                r.get("external_ids")
                    .and_then(|m| ovsdb_map_get(m, "neutron:router_name"))
                    == Some(rtr_name.as_str())
                    && r.get("external_ids")
                        .and_then(|m| ovsdb_map_get(m, "neutron:is_ext_gw"))
                        .map(|v| !v.eq_ignore_ascii_case("true"))
                        .unwrap_or(true)
            })
            .filter_map(|r| {
                r.get("external_ids")
                    .and_then(|m| ovsdb_map_get(m, "neutron:network_name"))
                    .map(String::from)
            })
            .collect();
        let ops = build_port_forwarding_delete_ops(spec, &existing_lbs, &router_ls_names)?;
        if !ops.is_empty() {
            if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
                error!(
                    "OVN NB sync_port_forwarding_delete({}) failed: {e}",
                    spec.pf_id
                );
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_trunk_subports_attach(
        &self,
        parent_port_id: &str,
        subports: &[OvnSubPortSpec],
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() || subports.is_empty() {
            return Ok(());
        }
        let parent_rows = self
            .nb
            .select(
                OVN_NB_DB,
                "Logical_Switch_Port",
                vec![json!(["name", "==", parent_port_id])],
                Some(vec!["_uuid", "type"]),
            )
            .await?;
        let Some(parent) = parent_rows.first() else {
            return Ok(());
        };
        if parent.get("type").and_then(Value::as_str) == Some("external") {
            return Ok(());
        }
        let ops = build_trunk_subports_attach_ops(parent_port_id, subports)?;
        if !ops.is_empty() {
            if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
                error!("OVN NB sync_trunk_subports_attach({parent_port_id}) failed: {e}");
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_trunk_subports_detach(
        &self,
        subports: &[OvnSubPortSpec],
    ) -> Result<(), OvnError> {
        if !self.nb.is_configured() || subports.is_empty() {
            return Ok(());
        }
        let ops = build_trunk_subports_detach_ops(subports);
        if !ops.is_empty() {
            if let Err(e) = self.nb.transact(OVN_NB_DB, ops).await {
                error!("OVN NB sync_trunk_subports_detach failed: {e}");
                return Err(e);
            }
        }
        Ok(())
    }

    async fn list_sb_agents(&self) -> Result<Vec<OvnAgentInfo>, OvnError> {
        if !self.sb.is_configured() {
            return Ok(Vec::new());
        }
        let nb_global_cfg = if self.nb.is_configured() {
            self.nb
                .select(OVN_NB_DB, "NB_Global", vec![], Some(vec!["nb_cfg"]))
                .await
                .ok()
                .and_then(|rows| rows.first().and_then(|r| r["nb_cfg"].as_i64()))
        } else {
            None
        };
        let chassis_rows = self
            .sb
            .select(
                OVN_SB_DB,
                "Chassis",
                vec![],
                Some(vec!["name", "hostname", "other_config", "external_ids"]),
            )
            .await
            .unwrap_or_default();
        let priv_rows = self
            .sb
            .select(
                OVN_SB_DB,
                "Chassis_Private",
                vec![],
                Some(vec!["name", "nb_cfg", "nb_cfg_timestamp", "external_ids"]),
            )
            .await
            .unwrap_or_default();

        let mut priv_by_name: HashMap<String, Value> = HashMap::new();
        for p in priv_rows {
            if let Some(n) = p["name"].as_str() {
                priv_by_name.insert(n.to_string(), p);
            }
        }

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let mut agents = Vec::new();
        for ch in chassis_rows {
            let cname = ch["name"].as_str().unwrap_or_default().to_string();
            let host = ch["hostname"].as_str().unwrap_or(&cname).to_string();
            let cms_opts = ch
                .get("other_config")
                .and_then(|m| ovsdb_map_get(m, "ovn-cms-options"))
                .unwrap_or("");
            let is_gw = cms_opts.contains("enable-chassis-as-gw");
            let bridge_maps = ch
                .get("other_config")
                .and_then(|m| ovsdb_map_get(m, "ovn-bridge-mappings"))
                .or_else(|| {
                    ch.get("external_ids")
                        .and_then(|m| ovsdb_map_get(m, "ovn-bridge-mappings"))
                })
                .unwrap_or("");
            let agent_type = if is_gw {
                "OVN Controller Gateway agent"
            } else {
                "OVN Controller agent"
            };

            let priv_row = priv_by_name.get(&cname);
            let chassis_nb_cfg = priv_row.and_then(|p| p["nb_cfg"].as_i64());
            let nb_cfg_ts_ms = priv_row.and_then(|p| p["nb_cfg_timestamp"].as_i64());
            let chassis_alive = Self::is_chassis_alive(
                nb_global_cfg,
                chassis_nb_cfg,
                nb_cfg_ts_ms,
                now_ms,
                self.agent_down_time_secs,
            );
            let hb = nb_cfg_ts_ms
                .and_then(DateTime::<Utc>::from_timestamp_millis)
                .unwrap_or(now);

            agents.push(OvnAgentInfo {
                id: cname.clone(),
                agent_type: agent_type.to_string(),
                binary: "ovn-controller".to_string(),
                topic: "n/a".to_string(),
                host: host.clone(),
                admin_state_up: true,
                alive: chassis_alive,
                availability_zone: "nova".to_string(),
                description: String::new(),
                created_at: hb,
                heartbeat_timestamp: hb,
                configurations: json!({
                    "chassis_name": cname,
                    "bridge-mappings": bridge_maps,
                    "enable-chassis-as-gw": is_gw
                }),
            });

            if let Some(priv_row) = priv_row {
                if let Some(meta_id) = priv_row
                    .get("external_ids")
                    .and_then(|m| ovsdb_map_get(m, "neutron:ovn-metadata-id"))
                    .filter(|s| !s.is_empty())
                {
                    let meta_nb_cfg = priv_row
                        .get("external_ids")
                        .and_then(|m| ovsdb_map_get(m, "neutron:ovn-metadata-sb-cfg"))
                        .and_then(|s| s.parse::<i64>().ok())
                        .or(chassis_nb_cfg);
                    let meta_alive = chassis_alive
                        && Self::is_chassis_alive(
                            nb_global_cfg,
                            meta_nb_cfg,
                            nb_cfg_ts_ms,
                            now_ms,
                            self.agent_down_time_secs,
                        );
                    agents.push(OvnAgentInfo {
                        id: meta_id.to_string(),
                        agent_type: "OVN Metadata agent".to_string(),
                        binary: "neutron-ovn-metadata-agent".to_string(),
                        topic: "n/a".to_string(),
                        host: host.clone(),
                        admin_state_up: true,
                        alive: meta_alive,
                        availability_zone: "nova".to_string(),
                        description: String::new(),
                        created_at: hb,
                        heartbeat_timestamp: hb,
                        configurations: json!({ "chassis_name": cname }),
                    });
                }
                // Exact 1:1 with neutron_vpnaas/services/vpn/ovn/agent_monitor.py (OVNVPNAgent).
                if let Some(vpn_id) = priv_row
                    .get("external_ids")
                    .and_then(|m| ovsdb_map_get(m, "neutron:ovn-vpnagent-id"))
                    .filter(|s| !s.is_empty())
                {
                    let vpn_nb_cfg = priv_row
                        .get("external_ids")
                        .and_then(|m| ovsdb_map_get(m, "neutron:ovn-vpnagent-sb-cfg"))
                        .and_then(|s| s.parse::<i64>().ok())
                        .or(chassis_nb_cfg);
                    let vpn_desc = priv_row
                        .get("external_ids")
                        .and_then(|m| ovsdb_map_get(m, "neutron:description-vpnagent"))
                        .unwrap_or_default()
                        .to_string();
                    let vpn_alive = chassis_alive
                        && Self::is_chassis_alive(
                            nb_global_cfg,
                            vpn_nb_cfg,
                            nb_cfg_ts_ms,
                            now_ms,
                            self.agent_down_time_secs,
                        );
                    agents.push(OvnAgentInfo {
                        id: vpn_id.to_string(),
                        agent_type: "VPN Agent".to_string(),
                        binary: "neutron-ovn-vpn-agent".to_string(),
                        topic: "n/a".to_string(),
                        host,
                        admin_state_up: true,
                        alive: vpn_alive,
                        availability_zone: "nova".to_string(),
                        description: vpn_desc,
                        created_at: hb,
                        heartbeat_timestamp: hb,
                        configurations: json!({ "chassis_name": cname }),
                    });
                }
            }
        }
        Ok(agents)
    }

    async fn list_sb_port_up_map(&self) -> Result<HashMap<String, bool>, OvnError> {
        if !self.sb.is_configured() {
            return Ok(HashMap::new());
        }
        let rows = self
            .sb
            .select(
                OVN_SB_DB,
                "Port_Binding",
                vec![],
                Some(vec!["logical_port", "up"]),
            )
            .await
            .unwrap_or_default();
        let mut map = HashMap::with_capacity(rows.len());
        for r in rows {
            if let Some(lp) = r["logical_port"].as_str() {
                let up = r["up"].as_bool().unwrap_or(false);
                map.insert(lp.to_string(), up);
            }
        }
        Ok(map)
    }
}
