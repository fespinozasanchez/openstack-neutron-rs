use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("Policy disallowed action '{action}'")]
    Forbidden { action: String },
}

#[derive(Debug, Clone, Default)]
pub struct PolicyContext {
    pub user_id: String,
    pub project_id: Option<String>,
    pub domain_id: Option<String>,
    pub roles: Vec<String>,
    pub system_scope: Option<String>,
}

impl PolicyContext {
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r.eq_ignore_ascii_case(role))
    }

    pub fn is_admin(&self) -> bool {
        self.has_role("admin")
    }

    pub fn is_service(&self) -> bool {
        self.has_role("service")
    }

    pub fn is_member(&self) -> bool {
        self.is_admin() || self.has_role("member") || self.has_role("manager")
    }

    pub fn is_reader(&self) -> bool {
        self.is_member() || self.has_role("reader")
    }
}

#[derive(Debug, Clone, Default)]
pub struct PolicyTarget {
    attrs: HashMap<String, String>,
}

impl PolicyTarget {
    pub fn with(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.attrs.insert(k.into(), v.into());
        self
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        self.attrs.get(k).map(String::as_str)
    }
}

/// Neutron `2026.2` `oslo.policy` RBAC enforcer.
#[derive(Debug, Clone)]
pub struct PolicyEnforcer {
    rules: HashMap<String, String>,
}

impl Default for PolicyEnforcer {
    fn default() -> Self {
        let mut r = HashMap::new();
        // Admin-only operations
        for act in [
            "get_agent",
            "update_agent",
            "delete_agent",
            "update_quota",
            "delete_quota",
            "create_flavor",
            "update_flavor",
            "delete_flavor",
            "create_service_profile",
            "update_service_profile",
            "delete_service_profile",
            "create_segment",
            "get_segment",
            "update_segment",
            "delete_segment",
            "get_network_ip_availability",
            "get_network_segment_range",
            "create_network_segment_range",
            "update_network_segment_range",
            "delete_network_segment_range",
            "get_bgp_speaker",
            "create_bgp_speaker",
            "update_bgp_speaker",
            "delete_bgp_speaker",
            "add_bgp_peer",
            "remove_bgp_peer",
            "add_gateway_network",
            "remove_gateway_network",
            "get_bgp_peer",
            "create_bgp_peer",
            "update_bgp_peer",
            "delete_bgp_peer",
            "create_metering_label",
            "delete_metering_label",
            "create_metering_label_rule",
            "delete_metering_label_rule",
            "create_default_security_group_rule",
            "delete_default_security_group_rule",
            "create_network:provider:network_type",
            "create_network:router:external",
            "update_port:binding:host_id",
            "create_port_binding",
            "delete_port_binding",
            "activate_port_binding",
            "create_dhcp-network",
            "delete_dhcp-network",
            "create_l3-router",
            "delete_l3-router",
        ] {
            r.insert(act.into(), "admin_or_service".into());
        }
        // Member or owner operations
        for act in [
            "create_network",
            "update_network",
            "delete_network",
            "create_subnet",
            "update_subnet",
            "delete_subnet",
            "create_subnetpool",
            "update_subnetpool",
            "delete_subnetpool",
            "onboard_network_subnets",
            "create_port",
            "update_port",
            "delete_port",
            "create_security_group",
            "update_security_group",
            "delete_security_group",
            "create_security_group_rule",
            "delete_security_group_rule",
            "create_router",
            "update_router",
            "delete_router",
            "add_router_interface",
            "remove_router_interface",
            "create_floatingip",
            "update_floatingip",
            "delete_floatingip",
            "create_floatingip_port_forwarding",
            "update_floatingip_port_forwarding",
            "delete_floatingip_port_forwarding",
            "create_qos_policy",
            "update_qos_policy",
            "delete_qos_policy",
            "create_trunk",
            "update_trunk",
            "delete_trunk",
            "create_rbac_policy",
            "update_rbac_policy",
            "delete_rbac_policy",
            "create_address_group",
            "update_address_group",
            "delete_address_group",
            "create_address_scope",
            "update_address_scope",
            "delete_address_scope",
            "create_vpnservice",
            "update_vpnservice",
            "delete_vpnservice",
            "create_ikepolicy",
            "update_ikepolicy",
            "delete_ikepolicy",
            "create_ipsecpolicy",
            "update_ipsecpolicy",
            "delete_ipsecpolicy",
            "create_ipsec_site_connection",
            "update_ipsec_site_connection",
            "delete_ipsec_site_connection",
            "create_endpoint_group",
            "update_endpoint_group",
            "delete_endpoint_group",
            "create_local_ip",
            "update_local_ip",
            "delete_local_ip",
            "create_local_ip_association",
            "delete_local_ip_association",
            "create_ndp_proxy",
            "update_ndp_proxy",
            "delete_ndp_proxy",
            "create_conntrack_helper",
            "update_conntrack_helper",
            "delete_conntrack_helper",
            "create_log",
            "update_log",
            "delete_log",
            "create_firewall_group",
            "update_firewall_group",
            "delete_firewall_group",
            "create_firewall_policy",
            "update_firewall_policy",
            "delete_firewall_policy",
            "create_firewall_rule",
            "update_firewall_rule",
            "delete_firewall_rule",
            "delete_auto_allocated_topology",
            "update_tag",
            "delete_tag",
        ] {
            r.insert(act.into(), "admin_or_member".into());
        }
        Self { rules: r }
    }
}

impl PolicyEnforcer {
    pub fn enforce(
        &self,
        action: &str,
        ctx: &PolicyContext,
        target: &PolicyTarget,
    ) -> Result<(), PolicyError> {
        if ctx.is_admin() || ctx.is_service() {
            return Ok(());
        }
        let rule = self
            .rules
            .get(action)
            .map(String::as_str)
            .unwrap_or("admin_or_reader");
        let allowed = match rule {
            "admin_or_service" => false,
            "admin_or_member" => {
                let owner_match = target
                    .get("project_id")
                    .map(|p| ctx.project_id.as_deref() == Some(p))
                    .unwrap_or(true);
                ctx.is_member() && owner_match
            }
            _ => {
                let owner_match = target
                    .get("project_id")
                    .map(|p| ctx.project_id.as_deref() == Some(p))
                    .unwrap_or(true);
                ctx.is_reader() && owner_match
            }
        };
        if allowed {
            Ok(())
        } else {
            Err(PolicyError::Forbidden {
                action: action.to_string(),
            })
        }
    }
}
