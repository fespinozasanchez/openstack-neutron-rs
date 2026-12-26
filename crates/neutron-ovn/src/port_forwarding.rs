//! Pure OVN Northbound Floating IP Port Forwarding `Load_Balancer` builders
//! matching upstream `neutron/services/portforwarding/drivers/ovn/driver.py`.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

use crate::ovsdb::{OvnError, ovsdb_map, ovsdb_map_entries, ovsdb_string_map};

pub const PORT_FORWARDING_PREFIX: &str = "pf-floatingip";
pub const PORT_FORWARDING_PLUGIN: &str = "port_forwarding_plugin";
pub const OVN_DEVICE_OWNER_EXT_ID_KEY: &str = "neutron:device_owner";
pub const OVN_FIP_EXT_ID_KEY: &str = "neutron:fip_id";
pub const OVN_ROUTER_NAME_EXT_ID_KEY: &str = "neutron:router_name";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvnPortForwardingSpec {
    pub pf_id: String,
    pub floatingip_id: String,
    pub floating_ip_address: String,
    pub router_id: String,
    pub internal_port_id: String,
    pub internal_ip_address: String,
    pub internal_port_start: i32,
    pub internal_port_end: i32,
    pub external_port_start: i32,
    pub external_port_end: i32,
    pub protocol: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedPortForwardingVip {
    pub lb_name: String,
    pub protocol: String,
    pub vip: String,
    pub backend: String,
}

/// Converts a Neutron port-forwarding JSON object into an [`OvnPortForwardingSpec`].
pub fn pf_value_to_ovn_spec(
    pf: &Value,
    fip_id: &str,
    floating_ip_address: &str,
    router_id: &str,
) -> OvnPortForwardingSpec {
    let i_start = pf["internal_port_start"]
        .as_i64()
        .or_else(|| pf["internal_port"].as_i64())
        .unwrap_or(0) as i32;
    let i_end = pf["internal_port_end"].as_i64().unwrap_or(i64::from(i_start)) as i32;
    let e_start = pf["external_port_start"]
        .as_i64()
        .or_else(|| pf["external_port"].as_i64())
        .unwrap_or(0) as i32;
    let e_end = pf["external_port_end"].as_i64().unwrap_or(i64::from(e_start)) as i32;
    OvnPortForwardingSpec {
        pf_id: pf["id"].as_str().unwrap_or_default().to_string(),
        floatingip_id: fip_id.to_string(),
        floating_ip_address: floating_ip_address.to_string(),
        router_id: router_id.to_string(),
        internal_port_id: pf["internal_port_id"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        internal_ip_address: pf["internal_ip_address"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        internal_port_start: i_start,
        internal_port_end: i_end,
        external_port_start: e_start,
        external_port_end: e_end,
        protocol: pf["protocol"].as_str().unwrap_or("tcp").to_string(),
    }
}

/// Normalizes a port-forwarding protocol to OVN `Load_Balancer.protocol`.
pub fn normalize_pf_protocol(protocol: &str) -> Result<&'static str, OvnError> {
    match protocol.trim().to_ascii_lowercase().as_str() {
        "tcp" | "6" => Ok("tcp"),
        "udp" | "17" => Ok("udp"),
        "sctp" | "132" => Ok("sctp"),
        other => Err(OvnError::Protocol(format!(
            "Unsupported port forwarding protocol '{other}' (expected tcp, udp, or sctp)"
        ))),
    }
}

/// Formats the OVN `Load_Balancer` name matching upstream `OVNPortForwardingHandler.lb_name`.
pub fn pf_lb_name(fip_id: &str, proto: &str, external_port_suffix: Option<i32>) -> String {
    match external_port_suffix {
        Some(port) => format!("{PORT_FORWARDING_PREFIX}-{fip_id}-{proto}-{port}"),
        None => format!("{PORT_FORWARDING_PREFIX}-{fip_id}-{proto}"),
    }
}

fn validate_port(port: i32, label: &str) -> Result<(), OvnError> {
    if !(1..=65535).contains(&port) {
        return Err(OvnError::Protocol(format!(
            "Invalid {label} port {port} (must be in 1..=65535)"
        )));
    }
    Ok(())
}

/// Formats `ip:port` for IPv4 or `[ip]:port` for IPv6.
pub fn format_endpoint(ip: &str, port: i32) -> String {
    let trimmed = ip.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

/// Unrolls a single port or port-range forwarding spec into individual OVN LB VIPs,
/// matching upstream `PortForwarding.unroll_port_ranges` (including M:1 ranges).
pub fn expand_port_forwarding_vips(
    spec: &OvnPortForwardingSpec,
) -> Result<Vec<ExpandedPortForwardingVip>, OvnError> {
    let proto = normalize_pf_protocol(&spec.protocol)?;
    if spec.floatingip_id.trim().is_empty() {
        return Err(OvnError::Protocol("Port forwarding floatingip_id cannot be empty".into()));
    }
    if spec.floating_ip_address.trim().is_empty() {
        return Err(OvnError::Protocol("Port forwarding floating_ip_address cannot be empty".into()));
    }
    if spec.internal_ip_address.trim().is_empty() {
        return Err(OvnError::Protocol("Port forwarding internal_ip_address cannot be empty".into()));
    }
    validate_port(spec.external_port_start, "external_port_start")?;
    validate_port(spec.external_port_end, "external_port_end")?;
    validate_port(spec.internal_port_start, "internal_port_start")?;
    validate_port(spec.internal_port_end, "internal_port_end")?;

    if spec.external_port_start > spec.external_port_end {
        return Err(OvnError::Protocol(format!(
            "external_port_start ({}) > external_port_end ({})",
            spec.external_port_start, spec.external_port_end
        )));
    }
    if spec.internal_port_start > spec.internal_port_end {
        return Err(OvnError::Protocol(format!(
            "internal_port_start ({}) > internal_port_end ({})",
            spec.internal_port_start, spec.internal_port_end
        )));
    }

    let ext_span = spec.external_port_end - spec.external_port_start;
    let int_span = spec.internal_port_end - spec.internal_port_start;
    if int_span != 0 && int_span != ext_span {
        return Err(OvnError::Protocol(format!(
            "Mismatched port range lengths: external span {ext_span}, internal span {int_span}"
        )));
    }

    let is_range = ext_span > 0;
    let mut out = Vec::with_capacity((ext_span + 1) as usize);
    for offset in 0..=ext_span {
        let ext_port = spec.external_port_start + offset;
        let int_port = if int_span == 0 {
            spec.internal_port_start
        } else {
            spec.internal_port_start + offset
        };
        let suffix = if is_range { Some(ext_port) } else { None };
        out.push(ExpandedPortForwardingVip {
            lb_name: pf_lb_name(&spec.floatingip_id, proto, suffix),
            protocol: proto.to_string(),
            vip: format_endpoint(&spec.floating_ip_address, ext_port),
            backend: format_endpoint(&spec.internal_ip_address, int_port),
        });
    }
    Ok(out)
}

/// Builds idempotent OVSDB operations to add/update port forwarding VIPs on OVN
/// `Load_Balancer`, attaching each LB to the parent `Logical_Router` and connected
/// internal `Logical_Switch`es.
pub fn build_port_forwarding_upsert_ops(
    spec: &OvnPortForwardingSpec,
    existing_lbs: &[Value],
    router_ls_names: &[String],
) -> Result<Vec<Value>, OvnError> {
    let expanded = expand_port_forwarding_vips(spec)?;
    let rtr_name = format!("neutron-{}", spec.router_id);
    let mut ops = Vec::new();

    // Group expanded VIPs by target LB name (single LB for non-range, per-port LB for range).
    let mut grouped: BTreeMap<String, Vec<ExpandedPortForwardingVip>> = BTreeMap::new();
    for entry in expanded {
        grouped.entry(entry.lb_name.clone()).or_default().push(entry);
    }

    for (idx, (lb_name, entries)) in grouped.iter().enumerate() {
        let proto = &entries[0].protocol;
        let existing_lb = existing_lbs
            .iter()
            .find(|r| r.get("name").and_then(Value::as_str) == Some(lb_name.as_str()));

        let mut vips: BTreeMap<String, String> = existing_lb
            .and_then(|r| r.get("vips"))
            .map(|v| ovsdb_map_entries(v).into_iter().collect())
            .unwrap_or_default();
        for e in entries {
            vips.insert(e.vip.clone(), e.backend.clone());
        }
        let vips_vec: Vec<(String, String)> = vips.into_iter().collect();

        let ext_ids = ovsdb_map(&[
            (OVN_DEVICE_OWNER_EXT_ID_KEY, PORT_FORWARDING_PLUGIN),
            (OVN_FIP_EXT_ID_KEY, &spec.floatingip_id),
            (OVN_ROUTER_NAME_EXT_ID_KEY, &rtr_name),
        ]);

        let lb_ref = if let Some(row) = existing_lb
            && let Some(uuid_val) = row.get("_uuid").cloned()
        {
            ops.push(json!({
                "op": "update",
                "table": "Load_Balancer",
                "where": [["_uuid", "==", uuid_val.clone()]],
                "row": {
                    "protocol": proto,
                    "vips": ovsdb_string_map(&vips_vec),
                    "external_ids": ext_ids,
                }
            }));
            uuid_val
        } else {
            let named = format!("pf_lb_{idx}");
            ops.push(json!({
                "op": "insert",
                "table": "Load_Balancer",
                "uuid-name": named,
                "row": {
                    "name": lb_name,
                    "protocol": proto,
                    "vips": ovsdb_string_map(&vips_vec),
                    "external_ids": ext_ids,
                }
            }));
            json!(["named-uuid", named])
        };

        ops.push(json!({
            "op": "mutate",
            "table": "Logical_Router",
            "where": [["name", "==", rtr_name]],
            "mutations": [["load_balancer", "insert", lb_ref.clone()]]
        }));
        for ls_name in router_ls_names {
            if !ls_name.trim().is_empty() {
                ops.push(json!({
                    "op": "mutate",
                    "table": "Logical_Switch",
                    "where": [["name", "==", ls_name]],
                    "mutations": [["load_balancer", "insert", lb_ref.clone()]]
                }));
            }
        }
    }

    Ok(ops)
}

/// Builds idempotent OVSDB operations removing port forwarding VIPs from OVN
/// `Load_Balancer`, deleting the LB row (and detaching from router/switches) when
/// its last VIP is removed.
pub fn build_port_forwarding_delete_ops(
    spec: &OvnPortForwardingSpec,
    existing_lbs: &[Value],
    router_ls_names: &[String],
) -> Result<Vec<Value>, OvnError> {
    let expanded = expand_port_forwarding_vips(spec)?;
    let rtr_name = format!("neutron-{}", spec.router_id);
    let mut ops = Vec::new();

    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in expanded {
        grouped
            .entry(entry.lb_name)
            .or_default()
            .push(entry.vip);
    }

    for (lb_name, vips_to_del) in grouped {
        let Some(existing_lb) = existing_lbs
            .iter()
            .find(|r| r.get("name").and_then(Value::as_str) == Some(lb_name.as_str()))
        else {
            continue;
        };
        let Some(uuid_val) = existing_lb.get("_uuid").cloned() else {
            continue;
        };
        let mut remaining: BTreeMap<String, String> = existing_lb
            .get("vips")
            .map(|v| ovsdb_map_entries(v).into_iter().collect())
            .unwrap_or_default();
        for vip in &vips_to_del {
            remaining.remove(vip);
        }
        if remaining.is_empty() {
            ops.push(json!({
                "op": "mutate",
                "table": "Logical_Router",
                "where": [["name", "==", rtr_name]],
                "mutations": [["load_balancer", "delete", uuid_val.clone()]]
            }));
            for ls_name in router_ls_names {
                if !ls_name.trim().is_empty() {
                    ops.push(json!({
                        "op": "mutate",
                        "table": "Logical_Switch",
                        "where": [["name", "==", ls_name]],
                        "mutations": [["load_balancer", "delete", uuid_val.clone()]]
                    }));
                }
            }
            ops.push(json!({
                "op": "delete",
                "table": "Load_Balancer",
                "where": [["_uuid", "==", uuid_val]]
            }));
        } else {
            let vips_vec: Vec<(String, String)> = remaining.into_iter().collect();
            ops.push(json!({
                "op": "update",
                "table": "Load_Balancer",
                "where": [["_uuid", "==", uuid_val]],
                "row": {
                    "vips": ovsdb_string_map(&vips_vec),
                }
            }));
        }
    }

    Ok(ops)
}
