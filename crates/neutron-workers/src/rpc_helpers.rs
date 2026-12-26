//! Pure helper functions for `q-dhcp-plugin` and `q-l3-plugin` RPC handlers.

use serde_json::Value;

pub const RESERVED_DHCP_DEVICE_ID: &str = "reserved_dhcp_port";

/// Filters network subnets by optional `enable_dhcp` flag and sorts deterministically
/// by `id` (required by upstream DHCP agent tag assignment).
pub fn filter_and_sort_subnets(subnets: Vec<Value>, enable_dhcp: Option<bool>) -> Vec<Value> {
    let mut out: Vec<Value> = subnets
        .into_iter()
        .filter(|s| match enable_dhcp {
            Some(want) => s.get("enable_dhcp").and_then(Value::as_bool) == Some(want),
            None => true,
        })
        .collect();
    out.sort_by(|a, b| {
        a.get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .cmp(b.get("id").and_then(Value::as_str).unwrap_or(""))
    });
    out
}

/// Exact 1:1 with `neutron/common/utils.py:get_dhcp_agent_device_id`:
/// computes `dhcp{uuid5(NAMESPACE_DNS, host.split('.')[0])}-{network_id}`
/// (optionally suffixed with `-{segmentation_id}`).
pub fn get_dhcp_agent_device_id(
    network_id: &str,
    host: &str,
    segmentation_id: Option<&str>,
) -> String {
    let local_hostname = host.split('.').next().unwrap_or(host);
    let host_uuid = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_DNS, local_hostname.as_bytes());
    match segmentation_id.filter(|s| !s.is_empty()) {
        Some(seg) => format!("dhcp{host_uuid}-{network_id}-{seg}"),
        None => format!("dhcp{host_uuid}-{network_id}"),
    }
}

/// Validates whether `device_id` belongs to a reserved or DHCP-agent-owned port
/// for `(network_id, host)` matching upstream `DhcpRpcCallback.update_dhcp_port`.
pub fn is_valid_dhcp_device_id(device_id: &str, network_id: &str, host: &str) -> bool {
    let dev = device_id.trim();
    if dev.is_empty() {
        return false;
    }
    if dev == RESERVED_DHCP_DEVICE_ID {
        return true;
    }
    if network_id.trim().is_empty() || host.trim().is_empty() {
        return false;
    }
    let expected = get_dhcp_agent_device_id(network_id.trim(), host.trim(), None);
    dev == expected || dev.starts_with(&format!("{expected}-"))
}

/// Parses and validates `fip_statuses` map for `update_floatingip_statuses`.
pub fn parse_fip_statuses(val: &Value) -> Result<Vec<(String, String)>, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "fip_statuses must be a JSON object mapping id -> status".to_string())?;
    let mut out = Vec::with_capacity(obj.len());
    for (id, status_val) in obj {
        if id.trim().is_empty() {
            return Err("fip_statuses contains an empty floatingip id".into());
        }
        let status = status_val
            .as_str()
            .ok_or_else(|| format!("status for floatingip {id} must be a string"))?
            .trim()
            .to_ascii_uppercase();
        if !matches!(status.as_str(), "ACTIVE" | "DOWN" | "ERROR") {
            return Err(format!(
                "invalid floatingip status '{status}' for {id} (expected ACTIVE, DOWN, or ERROR)"
            ));
        }
        out.push((id.clone(), status));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Filters router IDs by optional explicit list while preserving deterministic order.
pub fn filter_router_ids(all_ids: &[String], requested: Option<&[String]>) -> Vec<String> {
    match requested {
        None => all_ids.to_vec(),
        Some(req) => all_ids
            .iter()
            .filter(|id| req.iter().any(|r| r == *id))
            .cloned()
            .collect(),
    }
}

/// Returns the list of activated Neutron service plugins for `get_service_plugin_list`.
pub fn build_service_plugin_list(
    l3: bool,
    qos: bool,
    trunk: bool,
    port_forwarding: bool,
    vpnaas: bool,
) -> Vec<&'static str> {
    let mut plugins = Vec::new();
    if l3 {
        plugins.push("router");
    }
    if qos {
        plugins.push("qos");
    }
    if trunk {
        plugins.push("trunk");
    }
    if port_forwarding {
        plugins.push("port_forwarding");
    }
    if vpnaas {
        plugins.push("vpnaas");
    }
    plugins
}
