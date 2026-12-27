use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentRecord {
    pub id: String,
    pub network_id: String,
    pub network_type: String,
    pub physical_network: Option<String>,
    pub segmentation_id: Option<i32>,
    pub name: Option<String>,
    pub segment_index: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkRecord {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub status: String,
    pub admin_state_up: bool,
    pub shared: bool,
    pub external: bool,
    pub is_default: bool,
    pub mtu: i32,
    pub port_security_enabled: bool,
    pub vlan_transparent: Option<bool>,
    pub qinq: Option<bool>,
    pub dns_domain: Option<String>,
    pub qos_policy_id: Option<String>,
    pub availability_zone_hints: Vec<String>,
    pub subnets: Vec<String>,
    pub segments: Vec<SegmentRecord>,
    pub standard_attr_id: i64,
    pub revision_number: i64,
    pub description: String,
    pub created_at: Option<NaiveDateTime>,
    pub updated_at: Option<NaiveDateTime>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllocationPool {
    pub start: String,
    pub end: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRoute {
    pub destination: String,
    pub nexthop: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubnetRecord {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub network_id: String,
    pub ip_version: i32,
    pub cidr: String,
    pub gateway_ip: Option<String>,
    pub enable_dhcp: bool,
    pub ipv6_ra_mode: Option<String>,
    pub ipv6_address_mode: Option<String>,
    pub subnetpool_id: Option<String>,
    pub segment_id: Option<String>,
    pub allocation_pools: Vec<AllocationPool>,
    pub dns_nameservers: Vec<String>,
    pub host_routes: Vec<HostRoute>,
    pub service_types: Vec<String>,
    pub dns_publish_fixed_ip: bool,
    pub standard_attr_id: i64,
    pub revision_number: i64,
    pub description: String,
    pub created_at: Option<NaiveDateTime>,
    pub updated_at: Option<NaiveDateTime>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixedIp {
    pub subnet_id: String,
    pub ip_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowedAddressPair {
    pub ip_address: String,
    pub mac_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtraDhcpOpt {
    pub opt_name: String,
    pub opt_value: String,
    pub ip_version: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortRecord {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub network_id: String,
    pub mac_address: String,
    pub admin_state_up: bool,
    pub status: String,
    pub device_id: String,
    pub device_owner: String,
    pub fixed_ips: Vec<FixedIp>,
    pub security_groups: Vec<String>,
    pub allowed_address_pairs: Vec<AllowedAddressPair>,
    pub extra_dhcp_opts: Vec<ExtraDhcpOpt>,
    pub port_security_enabled: bool,
    pub binding_host_id: String,
    pub binding_vif_type: String,
    pub binding_vnic_type: String,
    pub binding_profile: Value,
    pub binding_vif_details: Value,
    pub dns_name: String,
    pub dns_domain: String,
    pub qos_policy_id: Option<String>,
    pub qos_network_policy_id: Option<String>,
    pub ip_allocation: String,
    pub standard_attr_id: i64,
    pub revision_number: i64,
    pub description: String,
    pub created_at: Option<NaiveDateTime>,
    pub updated_at: Option<NaiveDateTime>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityGroupRuleRecord {
    pub id: String,
    pub project_id: String,
    pub security_group_id: String,
    pub direction: String,
    pub ethertype: String,
    pub protocol: Option<String>,
    pub port_range_min: Option<i32>,
    pub port_range_max: Option<i32>,
    pub remote_ip_prefix: Option<String>,
    pub remote_group_id: Option<String>,
    pub remote_address_group_id: Option<String>,
    pub standard_attr_id: i64,
    pub revision_number: i64,
    pub description: String,
    pub created_at: Option<NaiveDateTime>,
    pub updated_at: Option<NaiveDateTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityGroupRecord {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub stateful: bool,
    pub shared: bool,
    pub rules: Vec<SecurityGroupRuleRecord>,
    pub standard_attr_id: i64,
    pub revision_number: i64,
    pub description: String,
    pub created_at: Option<NaiveDateTime>,
    pub updated_at: Option<NaiveDateTime>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterRecord {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub status: String,
    pub admin_state_up: bool,
    pub gw_port_id: Option<String>,
    pub external_gateway_info: Option<Value>,
    pub routes: Vec<HostRoute>,
    pub distributed: bool,
    pub ha: bool,
    pub flavor_id: Option<String>,
    pub availability_zone_hints: Vec<String>,
    pub enable_default_route_ecmp: bool,
    pub enable_default_route_bfd: bool,
    pub standard_attr_id: i64,
    pub revision_number: i64,
    pub description: String,
    pub created_at: Option<NaiveDateTime>,
    pub updated_at: Option<NaiveDateTime>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FloatingIpRecord {
    pub id: String,
    pub project_id: String,
    pub floating_ip_address: String,
    pub floating_network_id: String,
    pub floating_port_id: String,
    pub fixed_port_id: Option<String>,
    pub fixed_ip_address: Option<String>,
    pub router_id: Option<String>,
    pub status: String,
    pub qos_policy_id: Option<String>,
    pub standard_attr_id: i64,
    pub revision_number: i64,
    pub description: String,
    pub created_at: Option<NaiveDateTime>,
    pub updated_at: Option<NaiveDateTime>,
    pub tags: Vec<String>,
    pub port_forwardings: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RbacPolicyRecord {
    pub id: String,
    pub project_id: String,
    pub object_type: String,
    pub object_id: String,
    pub action: String,
    pub target_tenant: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub id: String,
    pub agent_type: String,
    pub binary: String,
    pub topic: String,
    pub host: String,
    pub admin_state_up: bool,
    pub alive: bool,
    pub created_at: Option<NaiveDateTime>,
    pub started_at: Option<NaiveDateTime>,
    pub heartbeat_timestamp: Option<NaiveDateTime>,
    pub description: String,
    pub configurations: Value,
    pub availability_zone: Option<String>,
    pub resources_synced: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QosPolicyRecord {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub shared: bool,
    pub is_default: bool,
    pub rules: Vec<Value>,
    pub standard_attr_id: i64,
    pub revision_number: i64,
    pub description: String,
    pub created_at: Option<NaiveDateTime>,
    pub updated_at: Option<NaiveDateTime>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubPortRecord {
    pub port_id: String,
    pub segmentation_type: String,
    pub segmentation_id: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrunkRecord {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub port_id: String,
    pub status: String,
    pub admin_state_up: bool,
    pub sub_ports: Vec<SubPortRecord>,
    pub standard_attr_id: i64,
    pub revision_number: i64,
    pub description: String,
    pub created_at: Option<NaiveDateTime>,
    pub updated_at: Option<NaiveDateTime>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubnetPoolRecord {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub ip_version: i32,
    pub default_prefixlen: i32,
    pub min_prefixlen: i32,
    pub max_prefixlen: i32,
    pub shared: bool,
    pub default_quota: Option<i32>,
    pub address_scope_id: Option<String>,
    pub is_default: bool,
    pub prefixes: Vec<String>,
    pub standard_attr_id: i64,
    pub revision_number: i64,
    pub description: String,
    pub created_at: Option<NaiveDateTime>,
    pub updated_at: Option<NaiveDateTime>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressScopeRecord {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub shared: bool,
    pub ip_version: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressGroupRecord {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub standard_attr_id: i64,
    pub revision_number: i64,
    pub description: String,
    pub created_at: Option<NaiveDateTime>,
    pub updated_at: Option<NaiveDateTime>,
}
