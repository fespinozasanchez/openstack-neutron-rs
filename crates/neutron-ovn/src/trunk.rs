//! Pure OVN Northbound Trunk subport sync builders matching upstream
//! `neutron/services/trunk/drivers/ovn/trunk_driver.py`.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ovsdb::{OvnError, ovsdb_map, ovsdb_set};

pub const TRUNK_SUBPORT_OWNER: &str = "trunk:subport";
pub const OVN_DEVICE_OWNER_EXT_ID_KEY: &str = "neutron:device_owner";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvnSubPortSpec {
    pub port_id: String,
    pub segmentation_type: String,
    pub segmentation_id: i32,
}

/// Validates a trunk subport specification for OVN (`vlan`, tag `1..=4094`).
pub fn validate_subport_spec(sp: &OvnSubPortSpec) -> Result<(), OvnError> {
    if sp.port_id.trim().is_empty() {
        return Err(OvnError::Protocol("Trunk subport port_id cannot be empty".into()));
    }
    if !sp.segmentation_type.eq_ignore_ascii_case("vlan") {
        return Err(OvnError::Protocol(format!(
            "Unsupported trunk segmentation_type '{}' for OVN (expected 'vlan')",
            sp.segmentation_type
        )));
    }
    if !(1..=4094).contains(&sp.segmentation_id) {
        return Err(OvnError::Protocol(format!(
            "Invalid trunk VLAN segmentation_id {} (must be in 1..=4094)",
            sp.segmentation_id
        )));
    }
    Ok(())
}

/// Builds OVSDB operations attaching trunk subports to `parent_port_id`, setting
/// `parent_name`, `tag_request`, and `external_ids["neutron:device_owner"] = "trunk:subport"`.
pub fn build_trunk_subports_attach_ops(
    parent_port_id: &str,
    subports: &[OvnSubPortSpec],
) -> Result<Vec<Value>, OvnError> {
    let parent = parent_port_id.trim();
    if parent.is_empty() {
        return Err(OvnError::Protocol("Trunk parent_port_id cannot be empty".into()));
    }
    let mut ops = Vec::with_capacity(subports.len() * 2);
    for sp in subports {
        validate_subport_spec(sp)?;
        if sp.port_id.trim() == parent {
            return Err(OvnError::Protocol(format!(
                "Subport '{}' cannot be its own trunk parent",
                sp.port_id
            )));
        }
        ops.push(json!({
            "op": "update",
            "table": "Logical_Switch_Port",
            "where": [["name", "==", sp.port_id]],
            "row": {
                "parent_name": parent,
                "tag_request": sp.segmentation_id,
            }
        }));
        ops.push(json!({
            "op": "mutate",
            "table": "Logical_Switch_Port",
            "where": [["name", "==", sp.port_id]],
            "mutations": [[
                "external_ids",
                "insert",
                ovsdb_map(&[(OVN_DEVICE_OWNER_EXT_ID_KEY, TRUNK_SUBPORT_OWNER)]),
            ]]
        }));
    }
    Ok(ops)
}

/// Builds OVSDB operations detaching trunk subports (clearing `parent_name`,
/// `tag_request`, setting `up: false`, and clearing `neutron:device_owner`).
pub fn build_trunk_subports_detach_ops(subports: &[OvnSubPortSpec]) -> Vec<Value> {
    let mut ops = Vec::with_capacity(subports.len() * 2);
    for sp in subports {
        if sp.port_id.trim().is_empty() {
            continue;
        }
        ops.push(json!({
            "op": "update",
            "table": "Logical_Switch_Port",
            "where": [["name", "==", sp.port_id]],
            "row": {
                "parent_name": ovsdb_set(vec![]),
                "tag_request": ovsdb_set(vec![]),
                "up": false,
            }
        }));
        ops.push(json!({
            "op": "mutate",
            "table": "Logical_Switch_Port",
            "where": [["name", "==", sp.port_id]],
            "mutations": [[
                "external_ids",
                "insert",
                ovsdb_map(&[(OVN_DEVICE_OWNER_EXT_ID_KEY, "")]),
            ]]
        }));
    }
    ops
}
