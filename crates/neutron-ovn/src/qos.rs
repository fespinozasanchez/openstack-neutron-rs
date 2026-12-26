//! Pure OVN Northbound QoS rule builders matching upstream
//! `neutron/plugins/ml2/drivers/ovn/mech_driver/ovsdb/extensions/qos.py`.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ovsdb::{
    OvnError, ovsdb_int_map, ovsdb_map, ovsdb_map_entries, ovsdb_map_get, ovsdb_string_map,
};

pub const OVN_QOS_DEFAULT_RULE_PRIORITY: i64 = 2002;
pub const OVN_QOS_FIP_RULE_PRIORITY: i64 = 2003;
pub const OVN_PORT_EXT_ID_KEY: &str = "neutron:port_id";
pub const OVN_FIP_EXT_ID_KEY: &str = "neutron:fip_id";
pub const OVN_ROUTER_ID_EXT_ID_KEY: &str = "neutron:router_id";
pub const LSP_OPTION_QOS_MAX_RATE: &str = "qos_max_rate";
pub const LSP_OPTION_QOS_BURST: &str = "qos_burst";
pub const LSP_OPTION_QOS_MIN_RATE: &str = "qos_min_rate";
pub const SI_BASE: i64 = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvnQosBandwidthLimitRule {
    pub max_kbps: i32,
    pub max_burst_kbps: Option<i32>,
    pub direction: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvnQosDscpRule {
    pub dscp_mark: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvnQosMinBandwidthRule {
    pub min_kbps: i32,
    pub direction: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvnQosRuleSet {
    pub bandwidth_limits: Vec<OvnQosBandwidthLimitRule>,
    pub dscp_marks: Vec<OvnQosDscpRule>,
    pub min_bandwidths: Vec<OvnQosMinBandwidthRule>,
}

impl OvnQosRuleSet {
    pub fn is_empty(&self) -> bool {
        self.bandwidth_limits.is_empty()
            && self.dscp_marks.is_empty()
            && self.min_bandwidths.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvnPortQosSpec {
    pub port_id: String,
    pub network_id: String,
    pub is_physical_network: bool,
    pub rules: OvnQosRuleSet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvnFipQosSpec {
    pub fip_id: String,
    pub network_id: String,
    pub router_id: Option<String>,
    pub gw_port_id: Option<String>,
    pub floating_ip_address: String,
    pub fixed_port_id: Option<String>,
    pub is_distributed: bool,
    pub rules: OvnQosRuleSet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvnRouterGwQosSpec {
    pub router_id: String,
    pub gw_port_id: Option<String>,
    pub gw_network_id: Option<String>,
    pub rules: OvnQosRuleSet,
}

/// Converts raw Neutron QoS policy rule JSON entries into an [`OvnQosRuleSet`].
pub fn qos_rules_from_policy_json(rules: &[Value]) -> OvnQosRuleSet {
    let mut set = OvnQosRuleSet::default();
    for r in rules {
        match r.get("type").and_then(Value::as_str) {
            Some("bandwidth_limit") => {
                if let Some(max_kbps) = r.get("max_kbps").and_then(Value::as_i64) {
                    set.bandwidth_limits.push(OvnQosBandwidthLimitRule {
                        max_kbps: max_kbps as i32,
                        max_burst_kbps: r
                            .get("max_burst_kbps")
                            .and_then(Value::as_i64)
                            .map(|v| v as i32),
                        direction: r
                            .get("direction")
                            .and_then(Value::as_str)
                            .unwrap_or("egress")
                            .to_string(),
                    });
                }
            }
            Some("dscp_marking") => {
                if let Some(dscp_mark) = r.get("dscp_mark").and_then(Value::as_i64) {
                    set.dscp_marks.push(OvnQosDscpRule {
                        dscp_mark: dscp_mark as i32,
                    });
                }
            }
            Some("minimum_bandwidth") => {
                if let Some(min_kbps) = r.get("min_kbps").and_then(Value::as_i64) {
                    set.min_bandwidths.push(OvnQosMinBandwidthRule {
                        min_kbps: min_kbps as i32,
                        direction: r
                            .get("direction")
                            .and_then(Value::as_str)
                            .unwrap_or("egress")
                            .to_string(),
                    });
                }
            }
            _ => {}
        }
    }
    set
}

/// Maps Neutron QoS direction (`"egress"`/`"ingress"`) to OVN NB `QoS.direction`.
pub fn ovn_qos_direction(direction: &str) -> Result<&'static str, OvnError> {
    match direction.trim().to_ascii_lowercase().as_str() {
        "egress" => Ok("from-lport"),
        "ingress" => Ok("to-lport"),
        other => Err(OvnError::Protocol(format!(
            "Invalid QoS direction '{other}' (expected 'egress' or 'ingress')"
        ))),
    }
}

/// Validates a DSCP marking value per RFC 2474 / Neutron valid DSCP marks:
/// even integers in `0..=56` excluding reserved `2, 4, 6`.
pub fn validate_dscp_mark(mark: i32) -> Result<i32, OvnError> {
    if !(0..=56).contains(&mark) || mark % 2 != 0 || matches!(mark, 2 | 4 | 6) {
        return Err(OvnError::Protocol(format!(
            "Invalid DSCP mark {mark} (must be even integer in 0..=56 excluding 2, 4, 6)"
        )));
    }
    Ok(mark)
}

/// Builds an OVN NB `QoS.match` expression matching upstream `_ovn_qos_rule_match`.
pub fn build_qos_rule_match(
    direction: &str,
    port_id: &str,
    ip_address: Option<&str>,
    resident_port: Option<&str>,
) -> Result<String, OvnError> {
    let port_id = port_id.trim();
    if port_id.is_empty() {
        return Err(OvnError::Protocol("QoS port_id cannot be empty".into()));
    }
    let (in_or_out, src_or_dst) = match direction.trim().to_ascii_lowercase().as_str() {
        "egress" => ("inport", "src"),
        "ingress" => ("outport", "dst"),
        other => {
            return Err(OvnError::Protocol(format!(
                "Invalid QoS direction '{other}' (expected 'egress' or 'ingress')"
            )));
        }
    };
    let mut expr = format!("{in_or_out} == \"{port_id}\"");
    if let (Some(ip), Some(res)) = (
        ip_address.map(str::trim).filter(|s| !s.is_empty()),
        resident_port.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        expr.push_str(&format!(
            " && ip4.{src_or_dst} == {ip} && is_chassis_resident(\"{res}\")"
        ));
    }
    Ok(expr)
}

/// Converts egress QoS bandwidth/min-bandwidth rules to `Logical_Switch_Port.options`
/// values in bits/s (and bits for burst) using `SI_BASE = 1000`, matching upstream `_ovn_lsp_rule`.
pub fn build_lsp_qos_options(rules: &OvnQosRuleSet) -> Result<Vec<(String, String)>, OvnError> {
    let mut out = Vec::new();
    let egress_bw = rules
        .bandwidth_limits
        .iter()
        .find(|r| r.direction.eq_ignore_ascii_case("egress"));
    let egress_min = rules
        .min_bandwidths
        .iter()
        .find(|r| r.direction.eq_ignore_ascii_case("egress"));

    if let Some(bw) = egress_bw {
        if bw.max_kbps < 0 {
            return Err(OvnError::Protocol(format!(
                "QoS max_kbps cannot be negative: {}",
                bw.max_kbps
            )));
        }
        let max_rate = i64::from(bw.max_kbps).saturating_mul(SI_BASE);
        out.push((LSP_OPTION_QOS_MAX_RATE.to_string(), max_rate.to_string()));
        if let Some(burst_kbps) = bw.max_burst_kbps.filter(|b| *b > 0) {
            let burst = i64::from(burst_kbps).saturating_mul(SI_BASE);
            out.push((LSP_OPTION_QOS_BURST.to_string(), burst.to_string()));
        }
    }
    if let Some(min_bw) = egress_min {
        if min_bw.min_kbps < 0 {
            return Err(OvnError::Protocol(format!(
                "QoS min_kbps cannot be negative: {}",
                min_bw.min_kbps
            )));
        }
        let min_rate = i64::from(min_bw.min_kbps).saturating_mul(SI_BASE);
        out.push((LSP_OPTION_QOS_MIN_RATE.to_string(), min_rate.to_string()));
    }
    Ok(out)
}

/// Merges new `qos_*` options into existing `Logical_Switch_Port.options`,
/// stripping old `qos_*` keys while preserving unrelated keys like `requested-chassis`.
pub fn merge_lsp_qos_options(
    existing_options: &Value,
    qos_options: &[(String, String)],
) -> Vec<(String, String)> {
    let mut merged: Vec<(String, String)> = ovsdb_map_entries(existing_options)
        .into_iter()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                LSP_OPTION_QOS_MAX_RATE | LSP_OPTION_QOS_BURST | LSP_OPTION_QOS_MIN_RATE
            )
        })
        .collect();
    merged.extend(qos_options.iter().cloned());
    merged.sort_by(|a, b| a.0.cmp(&b.0));
    merged
}

/// Builds a single OVN NB `QoS` table row with optional FIP IP/resident-port match.
#[allow(clippy::too_many_arguments)]
pub fn build_qos_row_with_match(
    direction: &str,
    port_id: &str,
    bw: Option<&OvnQosBandwidthLimitRule>,
    dscp: Option<&OvnQosDscpRule>,
    fip_id: Option<&str>,
    router_id: Option<&str>,
    ip_address: Option<&str>,
    resident_port: Option<&str>,
) -> Result<Option<Value>, OvnError> {
    if bw.is_none() && dscp.is_none() {
        return Ok(None);
    }
    let ovn_dir = ovn_qos_direction(direction)?;
    let match_expr = build_qos_rule_match(direction, port_id, ip_address, resident_port)?;
    let priority = if fip_id.is_some_and(|s| !s.trim().is_empty()) {
        OVN_QOS_FIP_RULE_PRIORITY
    } else {
        OVN_QOS_DEFAULT_RULE_PRIORITY
    };

    let mut bw_pairs: Vec<(&str, i64)> = Vec::new();
    if let Some(bw_rule) = bw {
        if bw_rule.max_kbps < 0 {
            return Err(OvnError::Protocol(format!(
                "QoS max_kbps cannot be negative: {}",
                bw_rule.max_kbps
            )));
        }
        bw_pairs.push(("rate", i64::from(bw_rule.max_kbps)));
        if let Some(burst) = bw_rule.max_burst_kbps.filter(|b| *b > 0) {
            bw_pairs.push(("burst", i64::from(burst)));
        }
    }

    let mut action_pairs: Vec<(&str, i64)> = Vec::new();
    if let Some(dscp_rule) = dscp {
        let mark = validate_dscp_mark(dscp_rule.dscp_mark)?;
        action_pairs.push(("dscp", i64::from(mark)));
    }

    let (ext_key, ext_val) = if let Some(fid) = fip_id.filter(|s| !s.trim().is_empty()) {
        (OVN_FIP_EXT_ID_KEY, fid)
    } else if let Some(rid) = router_id.filter(|s| !s.trim().is_empty()) {
        (OVN_ROUTER_ID_EXT_ID_KEY, rid)
    } else {
        (OVN_PORT_EXT_ID_KEY, port_id)
    };

    Ok(Some(json!({
        "direction": ovn_dir,
        "priority": priority,
        "match": match_expr,
        "bandwidth": ovsdb_int_map(&bw_pairs),
        "action": ovsdb_int_map(&action_pairs),
        "external_ids": ovsdb_map(&[(ext_key, ext_val)]),
    })))
}

/// Builds a single OVN NB `QoS` table row (combining bandwidth limit and DSCP mark
/// for the same direction, matching upstream `OVNClientQosExtension._ovn_qos_rule`).
pub fn build_qos_row(
    direction: &str,
    port_id: &str,
    bw: Option<&OvnQosBandwidthLimitRule>,
    dscp: Option<&OvnQosDscpRule>,
    fip_id: Option<&str>,
    router_id: Option<&str>,
) -> Result<Option<Value>, OvnError> {
    build_qos_row_with_match(direction, port_id, bw, dscp, fip_id, router_id, None, None)
}

/// Builds the full idempotent OVSDB transaction syncing QoS for a Neutron port:
/// - Removes any existing `QoS` rows referencing `neutron:port_id == spec.port_id`
///   from the Logical_Switch and deletes them.
/// - For physical networks with an egress `minimum_bandwidth` rule, configures
///   `LSP.options:{qos_max_rate, qos_burst, qos_min_rate}` and only writes DSCP to `QoS`.
/// - Otherwise clears `qos_*` keys from `LSP.options` and writes combined max-bw + DSCP
///   rows into the `QoS` table for both `egress` and `ingress`.
pub fn build_port_qos_sync_ops(
    spec: &OvnPortQosSpec,
    existing_qos_rows: &[Value],
    existing_lsp_options: &Value,
) -> Result<Vec<Value>, OvnError> {
    let ls_name = format!("neutron-{}", spec.network_id);
    let mut ops = Vec::new();

    // 1. Delete existing QoS rows owned by this port.
    for row in existing_qos_rows {
        let owned = row
            .get("external_ids")
            .and_then(|m| ovsdb_map_get(m, OVN_PORT_EXT_ID_KEY))
            == Some(spec.port_id.as_str());
        if owned && let Some(uuid_val) = row.get("_uuid").cloned() {
            ops.push(json!({
                "op": "mutate",
                "table": "Logical_Switch",
                "where": [["name", "==", ls_name]],
                "mutations": [["qos_rules", "delete", uuid_val.clone()]]
            }));
            ops.push(json!({
                "op": "delete",
                "table": "QoS",
                "where": [["_uuid", "==", uuid_val]]
            }));
        }
    }

    // 2. Determine whether egress uses LSP.options (physical network + min-bw rule).
    let has_egress_min_bw = spec
        .rules
        .min_bandwidths
        .iter()
        .any(|r| r.direction.eq_ignore_ascii_case("egress"));
    let use_lsp_egress = spec.is_physical_network && has_egress_min_bw;

    let desired_lsp_qos = if use_lsp_egress {
        build_lsp_qos_options(&spec.rules)?
    } else {
        Vec::new()
    };
    let existing_had_qos = ovsdb_map_entries(existing_lsp_options).iter().any(|(k, _)| {
        matches!(
            k.as_str(),
            LSP_OPTION_QOS_MAX_RATE | LSP_OPTION_QOS_BURST | LSP_OPTION_QOS_MIN_RATE
        )
    });
    if use_lsp_egress || existing_had_qos {
        let merged = merge_lsp_qos_options(existing_lsp_options, &desired_lsp_qos);
        ops.push(json!({
            "op": "update",
            "table": "Logical_Switch_Port",
            "where": [["name", "==", spec.port_id]],
            "row": { "options": ovsdb_string_map(&merged) }
        }));
    }

    // 3. Validate all provided rule directions before inserting anything.
    for bw in &spec.rules.bandwidth_limits {
        let _ = ovn_qos_direction(&bw.direction)?;
    }
    for min_bw in &spec.rules.min_bandwidths {
        let _ = ovn_qos_direction(&min_bw.direction)?;
    }

    // 4. Insert combined QoS table rows for egress and ingress.
    for dir in ["egress", "ingress"] {
        let bw = if dir == "egress" && use_lsp_egress {
            None
        } else {
            spec.rules
                .bandwidth_limits
                .iter()
                .find(|r| r.direction.eq_ignore_ascii_case(dir))
        };
        // Per upstream OVNClientQosExtension._qos_rules, DSCP marking is always applied on egress.
        let dscp = if dir == "egress" {
            spec.rules.dscp_marks.first()
        } else {
            None
        };
        if let Some(row) = build_qos_row(dir, &spec.port_id, bw, dscp, None, None)? {
            let named = format!("qos_{dir}");
            ops.push(json!({
                "op": "insert",
                "table": "QoS",
                "uuid-name": named,
                "row": row
            }));
            ops.push(json!({
                "op": "mutate",
                "table": "Logical_Switch",
                "where": [["name", "==", ls_name]],
                "mutations": [["qos_rules", "insert", ["named-uuid", named]]]
            }));
        }
    }

    Ok(ops)
}

/// Builds the full idempotent OVSDB transaction syncing QoS for a Floating IP
/// matching upstream `OVNClientQosExtension.update_floatingip`:
/// - Removes existing `QoS` rows referencing `neutron:fip_id == spec.fip_id`
///   from the external `Logical_Switch`.
/// - When `router_id`, `gw_port_id`, and non-empty rules are present, inserts
///   priority-2003 `QoS` rows matching `gw_port_id`, `ip4.{src,dst}`, and
///   `is_chassis_resident(resident_port)`.
pub fn build_fip_qos_sync_ops(
    spec: &OvnFipQosSpec,
    existing_qos_rows: &[Value],
) -> Result<Vec<Value>, OvnError> {
    let net_id = spec.network_id.trim();
    if net_id.is_empty() || spec.fip_id.trim().is_empty() {
        return Ok(Vec::new());
    }
    let ls_name = format!("neutron-{net_id}");
    let mut ops = Vec::new();

    for row in existing_qos_rows {
        let owned = row
            .get("external_ids")
            .and_then(|m| ovsdb_map_get(m, OVN_FIP_EXT_ID_KEY))
            == Some(spec.fip_id.as_str());
        if owned && let Some(uuid_val) = row.get("_uuid").cloned() {
            ops.push(json!({
                "op": "mutate",
                "table": "Logical_Switch",
                "where": [["name", "==", ls_name]],
                "mutations": [["qos_rules", "delete", uuid_val.clone()]]
            }));
            ops.push(json!({
                "op": "delete",
                "table": "QoS",
                "where": [["_uuid", "==", uuid_val]]
            }));
        }
    }

    let router_id = spec.router_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let gw_port_id = spec.gw_port_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let (Some(router_id), Some(gw_port_id)) = (router_id, gw_port_id) else {
        return Ok(ops);
    };
    if spec.rules.is_empty() {
        return Ok(ops);
    }

    for bw in &spec.rules.bandwidth_limits {
        let _ = ovn_qos_direction(&bw.direction)?;
    }
    for min_bw in &spec.rules.min_bandwidths {
        let _ = ovn_qos_direction(&min_bw.direction)?;
    }

    let cr_lrp_name = format!("cr-lrp-{gw_port_id}");
    let resident_port = if spec.is_distributed {
        spec.fixed_port_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    } else {
        Some(cr_lrp_name.as_str())
    };
    let ip_addr = Some(spec.floating_ip_address.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    for dir in ["egress", "ingress"] {
        let bw = spec
            .rules
            .bandwidth_limits
            .iter()
            .find(|r| r.direction.eq_ignore_ascii_case(dir));
        let dscp = if dir == "egress" {
            spec.rules.dscp_marks.first()
        } else {
            None
        };
        if let Some(row) = build_qos_row_with_match(
            dir,
            gw_port_id,
            bw,
            dscp,
            Some(&spec.fip_id),
            Some(router_id),
            ip_addr,
            resident_port,
        )? {
            let named = format!("fip_qos_{dir}");
            ops.push(json!({
                "op": "insert",
                "table": "QoS",
                "uuid-name": named,
                "row": row
            }));
            ops.push(json!({
                "op": "mutate",
                "table": "Logical_Switch",
                "where": [["name", "==", ls_name]],
                "mutations": [["qos_rules", "insert", ["named-uuid", named]]]
            }));
        }
    }

    Ok(ops)
}

/// Builds the full idempotent OVSDB transaction syncing QoS for a router gateway IP
/// matching upstream `OVNClientQosExtension.update_router`:
/// - Removes existing `QoS` rows referencing `neutron:router_id == spec.router_id`
///   from the gateway `Logical_Switch`.
/// - When `gw_port_id`, `gw_network_id`, and non-empty rules are present, inserts
///   priority-2002 `QoS` rows matching `gw_port_id`.
pub fn build_router_gw_qos_sync_ops(
    spec: &OvnRouterGwQosSpec,
    existing_qos_rows: &[Value],
) -> Result<Vec<Value>, OvnError> {
    let gw_net_id = spec
        .gw_network_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(gw_net_id) = gw_net_id else {
        return Ok(Vec::new());
    };
    if spec.router_id.trim().is_empty() {
        return Ok(Vec::new());
    }
    let ls_name = format!("neutron-{gw_net_id}");
    let mut ops = Vec::new();

    for row in existing_qos_rows {
        let owned = row
            .get("external_ids")
            .and_then(|m| ovsdb_map_get(m, OVN_ROUTER_ID_EXT_ID_KEY))
            == Some(spec.router_id.as_str());
        if owned && let Some(uuid_val) = row.get("_uuid").cloned() {
            ops.push(json!({
                "op": "mutate",
                "table": "Logical_Switch",
                "where": [["name", "==", ls_name]],
                "mutations": [["qos_rules", "delete", uuid_val.clone()]]
            }));
            ops.push(json!({
                "op": "delete",
                "table": "QoS",
                "where": [["_uuid", "==", uuid_val]]
            }));
        }
    }

    let gw_port_id = spec
        .gw_port_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(gw_port_id) = gw_port_id else {
        return Ok(ops);
    };
    if spec.rules.is_empty() {
        return Ok(ops);
    }

    for bw in &spec.rules.bandwidth_limits {
        let _ = ovn_qos_direction(&bw.direction)?;
    }
    for min_bw in &spec.rules.min_bandwidths {
        let _ = ovn_qos_direction(&min_bw.direction)?;
    }

    for dir in ["egress", "ingress"] {
        let bw = spec
            .rules
            .bandwidth_limits
            .iter()
            .find(|r| r.direction.eq_ignore_ascii_case(dir));
        let dscp = if dir == "egress" {
            spec.rules.dscp_marks.first()
        } else {
            None
        };
        if let Some(row) = build_qos_row(dir, gw_port_id, bw, dscp, None, Some(&spec.router_id))? {
            let named = format!("rtr_qos_{dir}");
            ops.push(json!({
                "op": "insert",
                "table": "QoS",
                "uuid-name": named,
                "row": row
            }));
            ops.push(json!({
                "op": "mutate",
                "table": "Logical_Switch",
                "where": [["name", "==", ls_name]],
                "mutations": [["qos_rules", "insert", ["named-uuid", named]]]
            }));
        }
    }

    Ok(ops)
}
