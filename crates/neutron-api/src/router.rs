use crate::{handlers, state::SharedState};
use axum::{
    Router,
    http::{HeaderValue, Method},
    routing::{delete, get, post, put},
};
use tower_http::{cors::CorsLayer, trace::TraceLayer};

pub fn build_router(state: SharedState) -> Router {
    let mut router = Router::new()
        // Healthcheck & Version Discovery (unauthenticated per OpenStack spec)
        .route("/healthcheck", get(handlers::discovery::healthcheck))
        .route("/", get(handlers::discovery::versions))
        .route("/v2.0", get(handlers::discovery::v2_root))
        .route("/v2.0/", get(handlers::discovery::v2_root))
        // Extensions
        .route("/v2.0/extensions", get(handlers::discovery::list_extensions))
        .route("/v2.0/extensions/{alias}", get(handlers::discovery::get_extension))
        // Networks, Segments, IP Availabilities, AZs, Segment Ranges, FloatingIP Pools
        .route(
            "/v2.0/networks",
            get(handlers::networks::list_networks).post(handlers::networks::create_network),
        )
        .route(
            "/v2.0/networks/{id}",
            get(handlers::networks::get_network)
                .put(handlers::networks::update_network)
                .delete(handlers::networks::delete_network),
        )
        .route("/v2.0/segments", get(handlers::networks::list_segments))
        .route(
            "/v2.0/network-ip-availabilities",
            get(handlers::networks::list_network_ip_availabilities),
        )
        .route(
            "/v2.0/network-ip-availabilities/{id}",
            get(handlers::networks::get_network_ip_availability),
        )
        .route(
            "/v2.0/availability_zones",
            get(handlers::networks::list_availability_zones),
        )
        .route(
            "/v2.0/network-segment-ranges",
            get(handlers::networks::list_network_segment_ranges),
        )
        .route(
            "/v2.0/floatingip-pools",
            get(handlers::networks::list_floatingip_pools),
        )
        // Subnets, Subnet Pools, Address Scopes
        .route(
            "/v2.0/subnets",
            get(handlers::subnets::list_subnets).post(handlers::subnets::create_subnet),
        )
        .route(
            "/v2.0/subnets/{id}",
            get(handlers::subnets::get_subnet)
                .put(handlers::subnets::update_subnet)
                .delete(handlers::subnets::delete_subnet),
        )
        .route(
            "/v2.0/subnetpools",
            get(handlers::subnets::list_subnetpools).post(handlers::subnets::create_subnetpool),
        )
        .route(
            "/v2.0/subnetpools/{id}",
            get(handlers::subnets::get_subnetpool).delete(handlers::subnets::delete_subnetpool),
        )
        .route(
            "/v2.0/address-scopes",
            get(handlers::subnets::list_address_scopes)
                .post(handlers::subnets::create_address_scope),
        )
        .route(
            "/v2.0/address-scopes/{id}",
            delete(handlers::subnets::delete_address_scope),
        )
        // Ports & Port Bindings
        .route(
            "/v2.0/ports",
            get(handlers::ports::list_ports).post(handlers::ports::create_port),
        )
        .route(
            "/v2.0/ports/{id}",
            get(handlers::ports::get_port)
                .put(handlers::ports::update_port)
                .delete(handlers::ports::delete_port),
        )
        .route(
            "/v2.0/ports/{id}/bindings",
            get(handlers::ports::list_port_bindings),
        )
        // Security Groups, Rules, Address Groups
        .route(
            "/v2.0/security-groups",
            get(handlers::security_groups::list_security_groups)
                .post(handlers::security_groups::create_security_group),
        )
        .route(
            "/v2.0/security-groups/{id}",
            get(handlers::security_groups::get_security_group)
                .put(handlers::security_groups::update_security_group)
                .delete(handlers::security_groups::delete_security_group),
        )
        .route(
            "/v2.0/security-group-rules",
            get(handlers::security_groups::list_security_group_rules)
                .post(handlers::security_groups::create_security_group_rule),
        )
        .route(
            "/v2.0/security-group-rules/{id}",
            get(handlers::security_groups::get_security_group_rule)
                .delete(handlers::security_groups::delete_security_group_rule),
        )
        .route(
            "/v2.0/address-groups",
            get(handlers::security_groups::list_address_groups)
                .post(handlers::security_groups::create_address_group),
        )
        .route(
            "/v2.0/address-groups/{id}",
            delete(handlers::security_groups::delete_address_group),
        )
        .route(
            "/v2.0/address-groups/{id}/add_addresses",
            put(handlers::security_groups::add_address_group_addresses),
        )
        .route(
            "/v2.0/address-groups/{id}/remove_addresses",
            put(handlers::security_groups::remove_address_group_addresses),
        )
        // Routers, Interfaces, Extraroutes, Floating IPs, Port Forwardings, Conntrack Helpers
        .route(
            "/v2.0/routers",
            get(handlers::routers::list_routers).post(handlers::routers::create_router),
        )
        .route(
            "/v2.0/routers/{id}",
            get(handlers::routers::get_router)
                .put(handlers::routers::update_router)
                .delete(handlers::routers::delete_router),
        )
        .route(
            "/v2.0/routers/{id}/add_router_interface",
            put(handlers::routers::add_router_interface),
        )
        .route(
            "/v2.0/routers/{id}/remove_router_interface",
            put(handlers::routers::remove_router_interface),
        )
        .route(
            "/v2.0/routers/{id}/add_extraroutes",
            put(handlers::routers::add_extraroutes),
        )
        .route(
            "/v2.0/routers/{id}/remove_extraroutes",
            put(handlers::routers::remove_extraroutes),
        )
        .route(
            "/v2.0/routers/{id}/conntrack_helpers",
            get(handlers::routers::list_conntrack_helpers),
        )
        .route(
            "/v2.0/floatingips",
            get(handlers::routers::list_floatingips).post(handlers::routers::create_floatingip),
        )
        .route(
            "/v2.0/floatingips/{id}",
            get(handlers::routers::get_floatingip)
                .put(handlers::routers::update_floatingip)
                .delete(handlers::routers::delete_floatingip),
        )
        .route(
            "/v2.0/floatingips/{id}/port_forwardings",
            get(handlers::routers::list_port_forwardings)
                .post(handlers::routers::create_port_forwarding),
        )
        .route(
            "/v2.0/floatingips/{fip_id}/port_forwardings/{pf_id}",
            delete(handlers::routers::delete_port_forwarding),
        )
        // QoS Policies & Rules
        .route(
            "/v2.0/qos/policies",
            get(handlers::qos_trunk::list_qos_policies)
                .post(handlers::qos_trunk::create_qos_policy),
        )
        .route(
            "/v2.0/qos/policies/{id}",
            get(handlers::qos_trunk::get_qos_policy)
                .delete(handlers::qos_trunk::delete_qos_policy),
        )
        .route(
            "/v2.0/qos/rule-types",
            get(handlers::qos_trunk::list_qos_rule_types),
        )
        .route(
            "/v2.0/qos/policies/{policy_id}/bandwidth_limit_rules",
            post(handlers::qos_trunk::create_qos_bandwidth_rule),
        )
        .route(
            "/v2.0/qos/policies/{policy_id}/bandwidth_limit_rules/{rule_id}",
            delete(handlers::qos_trunk::delete_qos_bandwidth_rule),
        )
        .route(
            "/v2.0/qos/policies/{policy_id}/dscp_marking_rules",
            post(handlers::qos_trunk::create_qos_dscp_rule),
        )
        .route(
            "/v2.0/qos/policies/{policy_id}/dscp_marking_rules/{rule_id}",
            delete(handlers::qos_trunk::delete_qos_dscp_rule),
        )
        // Trunks & Subports
        .route(
            "/v2.0/trunks",
            get(handlers::qos_trunk::list_trunks).post(handlers::qos_trunk::create_trunk),
        )
        .route(
            "/v2.0/trunks/{id}",
            get(handlers::qos_trunk::get_trunk).delete(handlers::qos_trunk::delete_trunk),
        )
        .route(
            "/v2.0/trunks/{id}/add_subports",
            put(handlers::qos_trunk::add_subports),
        )
        .route(
            "/v2.0/trunks/{id}/remove_subports",
            put(handlers::qos_trunk::remove_subports),
        )
        .route(
            "/v2.0/trunks/{id}/get_subports",
            get(handlers::qos_trunk::get_subports),
        )
        // RBAC Policies (canonical /v2.0/rbac-policies + /v2.0/policies alias)
        .route(
            "/v2.0/rbac-policies",
            get(handlers::admin_vpn::list_rbac_policies)
                .post(handlers::admin_vpn::create_rbac_policy),
        )
        .route(
            "/v2.0/rbac-policies/{id}",
            get(handlers::admin_vpn::get_rbac_policy)
                .delete(handlers::admin_vpn::delete_rbac_policy),
        )
        .route(
            "/v2.0/policies",
            get(handlers::admin_vpn::list_rbac_policies)
                .post(handlers::admin_vpn::create_rbac_policy),
        )
        .route(
            "/v2.0/policies/{id}",
            get(handlers::admin_vpn::get_rbac_policy)
                .delete(handlers::admin_vpn::delete_rbac_policy),
        )
        // DHCP & L3 Agent Scheduler routes (used by Horizon Admin Networks / Routers)
        .route(
            "/v2.0/networks/{id}/dhcp-agents",
            get(handlers::admin_vpn::list_network_dhcp_agents),
        )
        .route(
            "/v2.0/agents/{id}/dhcp-networks",
            get(handlers::admin_vpn::list_agent_dhcp_networks),
        )
        .route(
            "/v2.0/routers/{id}/l3-agents",
            get(handlers::admin_vpn::list_router_l3_agents),
        )
        .route(
            "/v2.0/agents/{id}/l3-routers",
            get(handlers::admin_vpn::list_agent_l3_routers),
        )
        // Quotas
        .route("/v2.0/quotas", get(handlers::admin_vpn::list_quotas))
        .route(
            "/v2.0/quotas/{project_id}",
            get(handlers::admin_vpn::get_quota)
                .put(handlers::admin_vpn::update_quota)
                .delete(handlers::admin_vpn::delete_quota),
        )
        .route(
            "/v2.0/quotas/{project_id}/default",
            get(handlers::admin_vpn::get_default_quota),
        )
        .route(
            "/v2.0/quotas/{project_id}/details",
            get(handlers::admin_vpn::get_quota_details),
        )
        // Agents, Service Providers, Flavors, Service Profiles
        .route("/v2.0/agents", get(handlers::admin_vpn::list_agents))
        .route("/v2.0/agents/{id}", get(handlers::admin_vpn::get_agent))
        .route(
            "/v2.0/service-providers",
            get(handlers::admin_vpn::list_service_providers),
        )
        .route("/v2.0/flavors", get(handlers::admin_vpn::list_flavors))
        .route(
            "/v2.0/service_profiles",
            get(handlers::admin_vpn::list_service_profiles),
        )
        // VPNaaS
        .route(
            "/v2.0/vpn/vpnservices",
            get(handlers::admin_vpn::list_vpnservices)
                .post(handlers::admin_vpn::create_vpnservice),
        )
        .route(
            "/v2.0/vpn/vpnservices/{id}",
            delete(handlers::admin_vpn::delete_vpnservice),
        )
        .route(
            "/v2.0/vpn/ikepolicies",
            get(handlers::admin_vpn::list_ikepolicies),
        )
        .route(
            "/v2.0/vpn/ipsecpolicies",
            get(handlers::admin_vpn::list_ipsecpolicies),
        )
        .route(
            "/v2.0/vpn/ipsec-site-connections",
            get(handlers::admin_vpn::list_ipsec_site_connections),
        )
        .route(
            "/v2.0/vpn/endpoint-groups",
            get(handlers::admin_vpn::list_vpn_endpoint_groups),
        )
        // Advanced Extensions: Local IPs, NDP Proxies, Logging, Metering, BGP
        .route("/v2.0/local_ips", get(handlers::admin_vpn::list_local_ips))
        .route(
            "/v2.0/ndp_proxies",
            get(handlers::admin_vpn::list_ndp_proxies),
        )
        .route("/v2.0/log/logs", get(handlers::admin_vpn::list_logs))
        .route(
            "/v2.0/log/loggable-resources",
            get(handlers::admin_vpn::list_loggable_resources),
        )
        .route(
            "/v2.0/metering/metering-labels",
            get(handlers::admin_vpn::list_metering_labels),
        )
        .route(
            "/v2.0/bgp-speakers",
            get(handlers::admin_vpn::list_bgp_speakers),
        )
        .route("/v2.0/bgp-peers", get(handlers::admin_vpn::list_bgp_peers))
        // Standard-Attr Tags across all taggable Neutron resources
        .route(
            "/v2.0/{res}/{id}/tags",
            get(handlers::admin_vpn::list_resource_tags)
                .put(handlers::admin_vpn::replace_resource_tags)
                .delete(handlers::admin_vpn::delete_all_resource_tags),
        )
        .route(
            "/v2.0/{res}/{id}/tags/{tag}",
            get(handlers::admin_vpn::check_resource_tag)
                .put(handlers::admin_vpn::add_resource_tag)
                .delete(handlers::admin_vpn::delete_resource_tag),
        )
        .layer(TraceLayer::new_for_http());

    if !state.cfg.cors_allowed_origins.is_empty() {
        let origins: Vec<HeaderValue> = state
            .cfg
            .cors_allowed_origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        if !origins.is_empty() {
            let cors = CorsLayer::new()
                .allow_origin(origins)
                .allow_methods([
                    Method::GET,
                    Method::POST,
                    Method::PUT,
                    Method::PATCH,
                    Method::DELETE,
                    Method::HEAD,
                    Method::OPTIONS,
                ]);
            router = router.layer(cors);
        }
    }

    router.with_state(state)
}
