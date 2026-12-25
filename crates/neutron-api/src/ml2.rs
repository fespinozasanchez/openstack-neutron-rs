//! ML2 MechanismDriver abstraction and registry.
//!
//! Allows `neutron-api` to select active mechanism drivers from `[ml2] mechanism_drivers`
//! instead of hardcoding `ovn`, and computes typed `vif_type` / `vif_details` metadata
//! for `ovn`, `openvswitch`, `sriovnicswitch`, and `macvtap`.

use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortBindingContext {
    pub port_id: String,
    pub network_id: String,
    pub network_type: Option<String>,
    pub segmentation_id: Option<i32>,
    pub physical_network: Option<String>,
    pub vnic_type: String,
    pub host_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PortBindingResult {
    pub driver_name: &'static str,
    pub vif_type: &'static str,
    pub vif_details: Value,
}

pub trait MechanismDriver: Send + Sync {
    fn name(&self) -> &'static str;
    fn supported_vnic_types(&self) -> &'static [&'static str];
    fn supported_network_types(&self) -> &'static [&'static str];
    fn supports_port(&self, ctx: &PortBindingContext) -> bool {
        let vnic_ok = self
            .supported_vnic_types()
            .iter()
            .any(|v| v.eq_ignore_ascii_case(&ctx.vnic_type));
        let net_ok = match ctx.network_type.as_deref() {
            Some(nt) => self
                .supported_network_types()
                .iter()
                .any(|n| n.eq_ignore_ascii_case(nt)),
            None => true,
        };
        vnic_ok && net_ok
    }
    fn bind_port(&self, ctx: &PortBindingContext) -> Option<PortBindingResult>;
}

pub struct OvnMechanismDriver;

impl MechanismDriver for OvnMechanismDriver {
    fn name(&self) -> &'static str {
        "ovn"
    }
    fn supported_vnic_types(&self) -> &'static [&'static str] {
        &["normal", "baremetal", "direct", "virtio-forwarder"]
    }
    fn supported_network_types(&self) -> &'static [&'static str] {
        &["local", "flat", "vlan", "geneve"]
    }
    fn bind_port(&self, ctx: &PortBindingContext) -> Option<PortBindingResult> {
        if !self.supports_port(ctx) {
            return None;
        }
        Some(PortBindingResult {
            driver_name: self.name(),
            vif_type: "ovs",
            vif_details: json!({
                "port_filter": true,
                "ovs_hybrid_plug": false,
                "connectivity": "l2"
            }),
        })
    }
}

pub struct OpenVSwitchMechanismDriver;

impl MechanismDriver for OpenVSwitchMechanismDriver {
    fn name(&self) -> &'static str {
        "openvswitch"
    }
    fn supported_vnic_types(&self) -> &'static [&'static str] {
        &["normal"]
    }
    fn supported_network_types(&self) -> &'static [&'static str] {
        &["local", "flat", "vlan", "gre", "vxlan"]
    }
    fn bind_port(&self, ctx: &PortBindingContext) -> Option<PortBindingResult> {
        if !self.supports_port(ctx) {
            return None;
        }
        Some(PortBindingResult {
            driver_name: self.name(),
            vif_type: "ovs",
            vif_details: json!({
                "port_filter": true,
                "ovs_hybrid_plug": true,
                "connectivity": "l2"
            }),
        })
    }
}

pub struct SriovMechanismDriver;

impl MechanismDriver for SriovMechanismDriver {
    fn name(&self) -> &'static str {
        "sriovnicswitch"
    }
    fn supported_vnic_types(&self) -> &'static [&'static str] {
        &["direct", "direct-physical", "macvtap"]
    }
    fn supported_network_types(&self) -> &'static [&'static str] {
        &["flat", "vlan"]
    }
    fn bind_port(&self, ctx: &PortBindingContext) -> Option<PortBindingResult> {
        if !self.supports_port(ctx) {
            return None;
        }
        let vif_type = if ctx.vnic_type.eq_ignore_ascii_case("macvtap") {
            "macvtap"
        } else {
            "hw_veb"
        };
        let mut details = serde_json::Map::new();
        details.insert("port_filter".into(), json!(false));
        details.insert("connectivity".into(), json!("l2"));
        if let Some(vid) = ctx.segmentation_id {
            details.insert("vlan".into(), json!(vid));
        }
        Some(PortBindingResult {
            driver_name: self.name(),
            vif_type,
            vif_details: Value::Object(details),
        })
    }
}

pub struct MacvtapMechanismDriver;

impl MechanismDriver for MacvtapMechanismDriver {
    fn name(&self) -> &'static str {
        "macvtap"
    }
    fn supported_vnic_types(&self) -> &'static [&'static str] {
        &["macvtap"]
    }
    fn supported_network_types(&self) -> &'static [&'static str] {
        &["flat", "vlan"]
    }
    fn bind_port(&self, ctx: &PortBindingContext) -> Option<PortBindingResult> {
        if !self.supports_port(ctx) {
            return None;
        }
        Some(PortBindingResult {
            driver_name: self.name(),
            vif_type: "macvtap",
            vif_details: json!({
                "port_filter": false,
                "connectivity": "l2"
            }),
        })
    }
}

/// Ordered registry of enabled ML2 mechanism drivers instantiated from configuration.
#[derive(Clone)]
pub struct MechanismDriverRegistry {
    drivers: Vec<Arc<dyn MechanismDriver>>,
    enabled_names: HashSet<String>,
}

impl Default for MechanismDriverRegistry {
    fn default() -> Self {
        Self::from_names(&["ovn".to_string()])
    }
}

impl MechanismDriverRegistry {
    pub fn from_names(names: &[String]) -> Self {
        let mut drivers: Vec<Arc<dyn MechanismDriver>> = Vec::new();
        let mut enabled_names: HashSet<String> = HashSet::new();
        for raw in names {
            let name = raw.trim().to_ascii_lowercase();
            if name.is_empty() || enabled_names.contains(&name) {
                continue;
            }
            let driver: Option<Arc<dyn MechanismDriver>> = match name.as_str() {
                "ovn" => Some(Arc::new(OvnMechanismDriver)),
                "openvswitch" => Some(Arc::new(OpenVSwitchMechanismDriver)),
                "sriovnicswitch" => Some(Arc::new(SriovMechanismDriver)),
                "macvtap" => Some(Arc::new(MacvtapMechanismDriver)),
                _ => {
                    tracing::warn!(driver = %name, "Ignoring unsupported ML2 mechanism driver");
                    None
                }
            };
            if let Some(d) = driver {
                enabled_names.insert(name);
                drivers.push(d);
            }
        }
        Self {
            drivers,
            enabled_names,
        }
    }

    pub fn has_driver(&self, name: &str) -> bool {
        self.enabled_names.contains(&name.trim().to_ascii_lowercase())
    }

    pub fn is_ovn_enabled(&self) -> bool {
        self.has_driver("ovn")
    }

    pub fn driver_names(&self) -> Vec<&'static str> {
        self.drivers.iter().map(|d| d.name()).collect()
    }

    /// Binds a port using the first enabled mechanism driver matching `ctx`.
    pub fn bind_port(&self, ctx: &PortBindingContext) -> Option<PortBindingResult> {
        self.drivers.iter().find_map(|d| d.bind_port(ctx))
    }
}
