use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use neutron_api::{AppState, build_router};
use neutron_auth::{AuthError, AuthenticatedIdentity, TokenValidator};
use neutron_config::NeutronConfig;
use neutron_ovn::NoopOvnBackend;
use neutron_policy::PolicyEnforcer;
use serde_json::Value;
use std::{collections::HashMap, sync::Arc};
use tower::ServiceExt;

struct MockValidator;

#[async_trait::async_trait]
impl TokenValidator for MockValidator {
    async fn validate(&self, token: &str) -> Result<AuthenticatedIdentity, AuthError> {
        match token {
            "admin-token" => Ok(AuthenticatedIdentity {
                user_id: "u-admin".into(),
                user_name: "admin".into(),
                project_id: Some("p-admin".into()),
                project_name: Some("admin".into()),
                domain_id: Some("default".into()),
                roles: vec!["admin".into(), "member".into()],
                system_scope: None,
                service_endpoints: HashMap::new(),
            }),
            "member-token" => Ok(AuthenticatedIdentity {
                user_id: "u-member".into(),
                user_name: "alice".into(),
                project_id: Some("p-tenant".into()),
                project_name: Some("demo".into()),
                domain_id: Some("default".into()),
                roles: vec!["member".into()],
                system_scope: None,
                service_endpoints: HashMap::new(),
            }),
            _ => Err(AuthError::Unauthorized("invalid token".into())),
        }
    }
}

fn test_app() -> axum::Router {
    let state = AppState::new(
        NeutronConfig::default(),
        None,
        Arc::new(MockValidator),
        PolicyEnforcer::default(),
        Arc::new(NoopOvnBackend),
    );
    build_router(state)
}

#[tokio::test]
async fn public_discovery_and_healthcheck_succeed_without_token() {
    let app = test_app();
    for path in ["/healthcheck", "/", "/v2.0", "/v2.0/"] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path {path} should return 200");
    }
}

#[tokio::test]
async fn all_protected_endpoints_reject_missing_or_invalid_token() {
    let app = test_app();
    let protected = [
        (Method::GET, "/v2.0/extensions"),
        (Method::GET, "/v2.0/networks"),
        (Method::POST, "/v2.0/networks"),
        (Method::GET, "/v2.0/subnets"),
        (Method::GET, "/v2.0/subnetpools"),
        (Method::GET, "/v2.0/address-scopes"),
        (Method::GET, "/v2.0/ports"),
        (Method::GET, "/v2.0/security-groups"),
        (Method::GET, "/v2.0/security-group-rules"),
        (Method::GET, "/v2.0/address-groups"),
        (Method::GET, "/v2.0/routers"),
        (Method::GET, "/v2.0/floatingips"),
        (Method::GET, "/v2.0/qos/policies"),
        (Method::GET, "/v2.0/qos/rule-types"),
        (Method::GET, "/v2.0/trunks"),
        (Method::GET, "/v2.0/policies"),
        (Method::GET, "/v2.0/quotas"),
        (Method::GET, "/v2.0/agents"),
        (Method::GET, "/v2.0/service-providers"),
        (Method::GET, "/v2.0/flavors"),
        (Method::GET, "/v2.0/vpn/vpnservices"),
        (Method::GET, "/v2.0/local_ips"),
        (Method::GET, "/v2.0/ndp_proxies"),
        (Method::GET, "/v2.0/log/logs"),
        (Method::GET, "/v2.0/metering/metering-labels"),
        (Method::GET, "/v2.0/bgp-speakers"),
        (Method::GET, "/v2.0/bgp-peers"),
        // Newly added routes & verbs
        (Method::PUT, "/v2.0/subnetpools/sp-1"),
        (Method::GET, "/v2.0/address-scopes/as-1"),
        (Method::PUT, "/v2.0/address-scopes/as-1"),
        (Method::GET, "/v2.0/address-groups/ag-1"),
        (Method::PUT, "/v2.0/address-groups/ag-1"),
        (Method::PUT, "/v2.0/trunks/tr-1"),
        (Method::PUT, "/v2.0/rbac-policies/rp-1"),
        (Method::PUT, "/v2.0/policies/rp-1"),
        (Method::PUT, "/v2.0/agents/ag-1"),
        (Method::DELETE, "/v2.0/agents/ag-1"),
        (Method::PUT, "/v2.0/qos/policies/qp-1"),
        (Method::GET, "/v2.0/qos/rule-types/bandwidth_limit"),
        (Method::GET, "/v2.0/qos/policies/qp-1/bandwidth_limit_rules"),
        (Method::GET, "/v2.0/qos/policies/qp-1/bandwidth_limit_rules/r-1"),
        (Method::PUT, "/v2.0/qos/policies/qp-1/bandwidth_limit_rules/r-1"),
        (Method::GET, "/v2.0/qos/policies/qp-1/dscp_marking_rules"),
        (Method::GET, "/v2.0/qos/policies/qp-1/dscp_marking_rules/r-1"),
        (Method::PUT, "/v2.0/qos/policies/qp-1/dscp_marking_rules/r-1"),
        (Method::GET, "/v2.0/qos/policies/qp-1/tags"),
        (Method::PUT, "/v2.0/qos/policies/qp-1/tags"),
        (Method::DELETE, "/v2.0/qos/policies/qp-1/tags"),
        (Method::GET, "/v2.0/qos/policies/qp-1/tags/prod"),
        (Method::PUT, "/v2.0/qos/policies/qp-1/tags/prod"),
        (Method::DELETE, "/v2.0/qos/policies/qp-1/tags/prod"),
        (Method::GET, "/v2.0/floatingips/f-1/port_forwardings/pf-1"),
        (Method::PUT, "/v2.0/floatingips/f-1/port_forwardings/pf-1"),
        (Method::POST, "/v2.0/routers/r-1/conntrack_helpers"),
        (Method::GET, "/v2.0/routers/r-1/conntrack_helpers/ch-1"),
        (Method::PUT, "/v2.0/routers/r-1/conntrack_helpers/ch-1"),
        (Method::DELETE, "/v2.0/routers/r-1/conntrack_helpers/ch-1"),
        (Method::PUT, "/v2.0/routers/r-1/add_external_gateways"),
        (Method::PUT, "/v2.0/routers/r-1/update_external_gateways"),
        (Method::PUT, "/v2.0/routers/r-1/remove_external_gateways"),
        (Method::GET, "/v2.0/default-security-group-rules"),
        (Method::POST, "/v2.0/default-security-group-rules"),
        (Method::GET, "/v2.0/default-security-group-rules/dsgr-1"),
        (Method::DELETE, "/v2.0/default-security-group-rules/dsgr-1"),
        (Method::GET, "/v2.0/auto-allocated-topology/p-tenant"),
        (Method::DELETE, "/v2.0/auto-allocated-topology/p-tenant"),
        (Method::GET, "/v2.0/vpn/vpnservices/v-1"),
        (Method::PUT, "/v2.0/vpn/vpnservices/v-1"),
        (Method::POST, "/v2.0/vpn/ikepolicies"),
        (Method::GET, "/v2.0/vpn/ikepolicies/ike-1"),
        (Method::PUT, "/v2.0/vpn/ikepolicies/ike-1"),
        (Method::DELETE, "/v2.0/vpn/ikepolicies/ike-1"),
        (Method::POST, "/v2.0/vpn/ipsecpolicies"),
        (Method::GET, "/v2.0/vpn/ipsecpolicies/ips-1"),
        (Method::PUT, "/v2.0/vpn/ipsecpolicies/ips-1"),
        (Method::DELETE, "/v2.0/vpn/ipsecpolicies/ips-1"),
        (Method::POST, "/v2.0/vpn/endpoint-groups"),
        (Method::GET, "/v2.0/vpn/endpoint-groups/ep-1"),
        (Method::PUT, "/v2.0/vpn/endpoint-groups/ep-1"),
        (Method::DELETE, "/v2.0/vpn/endpoint-groups/ep-1"),
        (Method::POST, "/v2.0/vpn/ipsec-site-connections"),
        (Method::GET, "/v2.0/vpn/ipsec-site-connections/conn-1"),
        (Method::PUT, "/v2.0/vpn/ipsec-site-connections/conn-1"),
        (Method::DELETE, "/v2.0/vpn/ipsec-site-connections/conn-1"),
        (Method::POST, "/v2.0/segments"),
        (Method::GET, "/v2.0/segments/s-1"),
        (Method::PUT, "/v2.0/segments/s-1"),
        (Method::DELETE, "/v2.0/segments/s-1"),
        (Method::POST, "/v2.0/network-segment-ranges"),
        (Method::GET, "/v2.0/network-segment-ranges/nsr-1"),
        (Method::PUT, "/v2.0/network-segment-ranges/nsr-1"),
        (Method::DELETE, "/v2.0/network-segment-ranges/nsr-1"),
        (Method::POST, "/v2.0/flavors"),
        (Method::GET, "/v2.0/flavors/fl-1"),
        (Method::PUT, "/v2.0/flavors/fl-1"),
        (Method::DELETE, "/v2.0/flavors/fl-1"),
        (Method::POST, "/v2.0/service_profiles"),
        (Method::GET, "/v2.0/service_profiles/sp-1"),
        (Method::PUT, "/v2.0/service_profiles/sp-1"),
        (Method::DELETE, "/v2.0/service_profiles/sp-1"),
        (Method::POST, "/v2.0/local_ips"),
        (Method::GET, "/v2.0/local_ips/lip-1"),
        (Method::PUT, "/v2.0/local_ips/lip-1"),
        (Method::DELETE, "/v2.0/local_ips/lip-1"),
        (Method::POST, "/v2.0/ndp_proxies"),
        (Method::GET, "/v2.0/ndp_proxies/ndp-1"),
        (Method::PUT, "/v2.0/ndp_proxies/ndp-1"),
        (Method::DELETE, "/v2.0/ndp_proxies/ndp-1"),
        (Method::POST, "/v2.0/log/logs"),
        (Method::GET, "/v2.0/log/logs/l-1"),
        (Method::PUT, "/v2.0/log/logs/l-1"),
        (Method::DELETE, "/v2.0/log/logs/l-1"),
        (Method::POST, "/v2.0/metering/metering-labels"),
        (Method::GET, "/v2.0/metering/metering-labels/ml-1"),
        (Method::DELETE, "/v2.0/metering/metering-labels/ml-1"),
        (Method::POST, "/v2.0/bgp-speakers"),
        (Method::GET, "/v2.0/bgp-speakers/bs-1"),
        (Method::PUT, "/v2.0/bgp-speakers/bs-1"),
        (Method::DELETE, "/v2.0/bgp-speakers/bs-1"),
        (Method::POST, "/v2.0/bgp-peers"),
        (Method::GET, "/v2.0/bgp-peers/bp-1"),
        (Method::PUT, "/v2.0/bgp-peers/bp-1"),
        (Method::DELETE, "/v2.0/bgp-peers/bp-1"),
        (Method::GET, "/v2.0/fwaas/firewall_groups"),
        (Method::POST, "/v2.0/fwaas/firewall_groups"),
        (Method::GET, "/v2.0/fwaas/firewall_groups/fg-1"),
        (Method::PUT, "/v2.0/fwaas/firewall_groups/fg-1"),
        (Method::DELETE, "/v2.0/fwaas/firewall_groups/fg-1"),
        (Method::GET, "/v2.0/fwaas/firewall_policies"),
        (Method::POST, "/v2.0/fwaas/firewall_policies"),
        (Method::GET, "/v2.0/fwaas/firewall_policies/fp-1"),
        (Method::PUT, "/v2.0/fwaas/firewall_policies/fp-1"),
        (Method::DELETE, "/v2.0/fwaas/firewall_policies/fp-1"),
        (Method::GET, "/v2.0/fwaas/firewall_rules"),
        (Method::POST, "/v2.0/fwaas/firewall_rules"),
        (Method::GET, "/v2.0/fwaas/firewall_rules/fr-1"),
        (Method::PUT, "/v2.0/fwaas/firewall_rules/fr-1"),
        (Method::DELETE, "/v2.0/fwaas/firewall_rules/fr-1"),
        // 1. Subnetpool Prefix Operations & Onboard
        (Method::PUT, "/v2.0/subnetpools/sp-1/add_prefixes"),
        (Method::PUT, "/v2.0/subnetpools/sp-1/remove_prefixes"),
        (Method::PUT, "/v2.0/subnetpools/sp-1/onboard_network_subnets"),
        // 2. Extended Port Bindings
        (Method::GET, "/v2.0/ports/p-1/bindings"),
        (Method::POST, "/v2.0/ports/p-1/bindings"),
        (Method::GET, "/v2.0/ports/p-1/bindings/compute-1"),
        (Method::DELETE, "/v2.0/ports/p-1/bindings/compute-1"),
        (Method::PUT, "/v2.0/ports/p-1/bindings/compute-1/activate"),
        // 3. QoS Additional Rule Types & Aliases
        (Method::GET, "/v2.0/qos/policies/qp-1/minimum_bandwidth_rules"),
        (Method::POST, "/v2.0/qos/policies/qp-1/minimum_bandwidth_rules"),
        (Method::GET, "/v2.0/qos/policies/qp-1/minimum_bandwidth_rules/r-1"),
        (Method::PUT, "/v2.0/qos/policies/qp-1/minimum_bandwidth_rules/r-1"),
        (Method::DELETE, "/v2.0/qos/policies/qp-1/minimum_bandwidth_rules/r-1"),
        (Method::GET, "/v2.0/qos/policies/qp-1/minimum_packet_rate_rules"),
        (Method::POST, "/v2.0/qos/policies/qp-1/minimum_packet_rate_rules"),
        (Method::GET, "/v2.0/qos/policies/qp-1/minimum_packet_rate_rules/r-1"),
        (Method::PUT, "/v2.0/qos/policies/qp-1/minimum_packet_rate_rules/r-1"),
        (Method::DELETE, "/v2.0/qos/policies/qp-1/minimum_packet_rate_rules/r-1"),
        (Method::GET, "/v2.0/qos/policies/qp-1/packet_rate_limit_rules"),
        (Method::POST, "/v2.0/qos/policies/qp-1/packet_rate_limit_rules"),
        (Method::GET, "/v2.0/qos/policies/qp-1/packet_rate_limit_rules/r-1"),
        (Method::PUT, "/v2.0/qos/policies/qp-1/packet_rate_limit_rules/r-1"),
        (Method::DELETE, "/v2.0/qos/policies/qp-1/packet_rate_limit_rules/r-1"),
        (Method::GET, "/v2.0/qos/alias-bandwidth-limit-rules/r-1"),
        (Method::PUT, "/v2.0/qos/alias-bandwidth-limit-rules/r-1"),
        (Method::DELETE, "/v2.0/qos/alias-bandwidth-limit-rules/r-1"),
        (Method::GET, "/v2.0/qos/alias-dscp-marking-rules/r-1"),
        (Method::PUT, "/v2.0/qos/alias-dscp-marking-rules/r-1"),
        (Method::DELETE, "/v2.0/qos/alias-dscp-marking-rules/r-1"),
        (Method::GET, "/v2.0/qos/alias-minimum-bandwidth-rules/r-1"),
        (Method::PUT, "/v2.0/qos/alias-minimum-bandwidth-rules/r-1"),
        (Method::DELETE, "/v2.0/qos/alias-minimum-bandwidth-rules/r-1"),
        (Method::GET, "/v2.0/qos/alias-minimum-packet-rate-rules/r-1"),
        (Method::PUT, "/v2.0/qos/alias-minimum-packet-rate-rules/r-1"),
        (Method::DELETE, "/v2.0/qos/alias-minimum-packet-rate-rules/r-1"),
        // 4. DHCP & L3 Agent Scheduler Write Verbs
        (Method::POST, "/v2.0/agents/ag-1/dhcp-networks"),
        (Method::DELETE, "/v2.0/agents/ag-1/dhcp-networks/net-1"),
        (Method::POST, "/v2.0/agents/ag-1/l3-routers"),
        (Method::DELETE, "/v2.0/agents/ag-1/l3-routers/rtr-1"),
        // 5. Local IP Port Associations, Metering Label Rules & BGP Speaker Member Actions
        (Method::GET, "/v2.0/local_ips/lip-1/port_associations"),
        (Method::POST, "/v2.0/local_ips/lip-1/port_associations"),
        (Method::GET, "/v2.0/local_ips/lip-1/port_associations/port-1"),
        (Method::DELETE, "/v2.0/local_ips/lip-1/port_associations/port-1"),
        (Method::GET, "/v2.0/metering/metering-label-rules"),
        (Method::POST, "/v2.0/metering/metering-label-rules"),
        (Method::GET, "/v2.0/metering/metering-label-rules/mlr-1"),
        (Method::DELETE, "/v2.0/metering/metering-label-rules/mlr-1"),
        (Method::PUT, "/v2.0/bgp-speakers/bs-1/add_bgp_peer"),
        (Method::PUT, "/v2.0/bgp-speakers/bs-1/remove_bgp_peer"),
        (Method::PUT, "/v2.0/bgp-speakers/bs-1/add_gateway_network"),
        (Method::PUT, "/v2.0/bgp-speakers/bs-1/remove_gateway_network"),
        (Method::GET, "/v2.0/bgp-speakers/bs-1/get_advertised_routes"),
    ];

    for (method, path) in protected {
        // 1. No token -> 401
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "missing token must fail with 401 on {method} {path}"
        );

        // 2. Spoofed token -> 401
        let resp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header("content-type", "application/json")
                    .header("X-Auth-Token", "forged-token")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp2.status(),
            StatusCode::UNAUTHORIZED,
            "forged token must fail with 401 on {method} {path}"
        );
    }
}

#[tokio::test]
async fn member_cannot_bypass_admin_only_endpoints() {
    let app = test_app();
    let admin_only = [
        (Method::GET, "/v2.0/agents"),
        (Method::GET, "/v2.0/segments"),
        (Method::GET, "/v2.0/network-ip-availabilities"),
        (Method::GET, "/v2.0/network-segment-ranges"),
        (Method::PUT, "/v2.0/quotas/p-tenant"),
        (Method::DELETE, "/v2.0/quotas/p-tenant"),
        (Method::GET, "/v2.0/bgp-speakers"),
        (Method::GET, "/v2.0/bgp-peers"),
        (Method::PUT, "/v2.0/agents/ag-1"),
        (Method::DELETE, "/v2.0/agents/ag-1"),
        (Method::POST, "/v2.0/segments"),
        (Method::POST, "/v2.0/network-segment-ranges"),
        (Method::POST, "/v2.0/flavors"),
        (Method::POST, "/v2.0/service_profiles"),
        (Method::POST, "/v2.0/default-security-group-rules"),
        (Method::DELETE, "/v2.0/default-security-group-rules/dsgr-1"),
        (Method::POST, "/v2.0/metering/metering-labels"),
        (Method::DELETE, "/v2.0/metering/metering-labels/ml-1"),
        (Method::POST, "/v2.0/bgp-speakers"),
        (Method::POST, "/v2.0/bgp-peers"),
        // Newly added admin-only extension routes
        (Method::POST, "/v2.0/ports/p-1/bindings"),
        (Method::DELETE, "/v2.0/ports/p-1/bindings/compute-1"),
        (Method::PUT, "/v2.0/ports/p-1/bindings/compute-1/activate"),
        (Method::POST, "/v2.0/agents/ag-1/dhcp-networks"),
        (Method::DELETE, "/v2.0/agents/ag-1/dhcp-networks/net-1"),
        (Method::POST, "/v2.0/agents/ag-1/l3-routers"),
        (Method::DELETE, "/v2.0/agents/ag-1/l3-routers/rtr-1"),
        (Method::POST, "/v2.0/metering/metering-label-rules"),
        (Method::DELETE, "/v2.0/metering/metering-label-rules/mlr-1"),
        (Method::PUT, "/v2.0/bgp-speakers/bs-1/add_bgp_peer"),
        (Method::PUT, "/v2.0/bgp-speakers/bs-1/remove_bgp_peer"),
        (Method::PUT, "/v2.0/bgp-speakers/bs-1/add_gateway_network"),
        (Method::PUT, "/v2.0/bgp-speakers/bs-1/remove_gateway_network"),
        (Method::GET, "/v2.0/bgp-speakers/bs-1/get_advertised_routes"),
        // Cross-tenant isolation checks
        (Method::GET, "/v2.0/quotas/p-other"),
        (Method::GET, "/v2.0/quotas/p-other/details"),
        (Method::GET, "/v2.0/auto-allocated-topology/p-other"),
        (Method::DELETE, "/v2.0/auto-allocated-topology/p-other"),
    ];

    for (method, path) in admin_only {
        let req = Request::builder()
            .method(method.clone())
            .uri(path)
            .header("X-Auth-Token", "member-token")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "member must be denied with 403 on admin-only {method} {path}"
        );
    }
}

#[tokio::test]
async fn valid_token_can_list_all_extensions_and_qos_rule_types() {
    let app = test_app();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v2.0/extensions")
                .header("X-Auth-Token", "member-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let exts = json["extensions"].as_array().unwrap();
    assert!(exts.len() >= 100, "expected >=100 extensions, got {}", exts.len());

    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v2.0/qos/rule-types")
                .header("X-Auth-Token", "member-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);

    let resp3 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v2.0/qos/rule-types/bandwidth_limit")
                .header("X-Auth-Token", "member-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);

    let resp4 = app
        .oneshot(
            Request::builder()
                .uri("/v2.0/service-providers?service_type=VPN")
                .header("X-Auth-Token", "member-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp4.status(), StatusCode::OK);
    let sp_body = axum::body::to_bytes(resp4.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let sp_json: Value = serde_json::from_slice(&sp_body).unwrap();
    assert_eq!(sp_json["service_providers"].as_array().unwrap().len(), 1);
    assert_eq!(sp_json["service_providers"][0]["name"], "strongswan");
}

#[tokio::test]
async fn v2_root_advertises_core_and_extension_resources() {
    let app = test_app();
    let resp = app
        .oneshot(Request::builder().uri("/v2.0/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let cols: Vec<&str> = json["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["collection"].as_str())
        .collect();
    for expected in [
        "networks",
        "subnets",
        "subnetpools",
        "ports",
        "routers",
        "floatingips",
        "security-groups",
        "default-security-group-rules",
        "address-groups",
        "qos/policies",
        "trunks",
        "rbac-policies",
        "vpn/vpnservices",
        "fwaas/firewall_groups",
        "metering/metering-label-rules",
        "bgp-speakers",
    ] {
        assert!(cols.contains(&expected), "missing resource {expected} in /v2.0/");
    }
}

#[tokio::test]
async fn all_new_extension_routes_are_mounted_and_accept_expected_verbs() {
    let app = test_app();
    let mounted = [
        (Method::PUT, "/v2.0/subnetpools/sp-1/add_prefixes"),
        (Method::PUT, "/v2.0/subnetpools/sp-1/remove_prefixes"),
        (Method::PUT, "/v2.0/subnetpools/sp-1/onboard_network_subnets"),
        (Method::GET, "/v2.0/ports/p-1/bindings"),
        (Method::POST, "/v2.0/ports/p-1/bindings"),
        (Method::GET, "/v2.0/ports/p-1/bindings/compute-1"),
        (Method::DELETE, "/v2.0/ports/p-1/bindings/compute-1"),
        (Method::PUT, "/v2.0/ports/p-1/bindings/compute-1/activate"),
        (Method::GET, "/v2.0/qos/policies/qp-1/minimum_bandwidth_rules"),
        (Method::POST, "/v2.0/qos/policies/qp-1/minimum_bandwidth_rules"),
        (Method::GET, "/v2.0/qos/policies/qp-1/minimum_bandwidth_rules/r-1"),
        (Method::PUT, "/v2.0/qos/policies/qp-1/minimum_bandwidth_rules/r-1"),
        (Method::DELETE, "/v2.0/qos/policies/qp-1/minimum_bandwidth_rules/r-1"),
        (Method::GET, "/v2.0/qos/policies/qp-1/minimum_packet_rate_rules"),
        (Method::POST, "/v2.0/qos/policies/qp-1/minimum_packet_rate_rules"),
        (Method::GET, "/v2.0/qos/policies/qp-1/minimum_packet_rate_rules/r-1"),
        (Method::PUT, "/v2.0/qos/policies/qp-1/minimum_packet_rate_rules/r-1"),
        (Method::DELETE, "/v2.0/qos/policies/qp-1/minimum_packet_rate_rules/r-1"),
        (Method::GET, "/v2.0/qos/policies/qp-1/packet_rate_limit_rules"),
        (Method::POST, "/v2.0/qos/policies/qp-1/packet_rate_limit_rules"),
        (Method::GET, "/v2.0/qos/policies/qp-1/packet_rate_limit_rules/r-1"),
        (Method::PUT, "/v2.0/qos/policies/qp-1/packet_rate_limit_rules/r-1"),
        (Method::DELETE, "/v2.0/qos/policies/qp-1/packet_rate_limit_rules/r-1"),
        (Method::GET, "/v2.0/qos/alias-bandwidth-limit-rules/r-1"),
        (Method::PUT, "/v2.0/qos/alias-bandwidth-limit-rules/r-1"),
        (Method::DELETE, "/v2.0/qos/alias-bandwidth-limit-rules/r-1"),
        (Method::GET, "/v2.0/qos/alias-dscp-marking-rules/r-1"),
        (Method::PUT, "/v2.0/qos/alias-dscp-marking-rules/r-1"),
        (Method::DELETE, "/v2.0/qos/alias-dscp-marking-rules/r-1"),
        (Method::GET, "/v2.0/qos/alias-minimum-bandwidth-rules/r-1"),
        (Method::PUT, "/v2.0/qos/alias-minimum-bandwidth-rules/r-1"),
        (Method::DELETE, "/v2.0/qos/alias-minimum-bandwidth-rules/r-1"),
        (Method::GET, "/v2.0/qos/alias-minimum-packet-rate-rules/r-1"),
        (Method::PUT, "/v2.0/qos/alias-minimum-packet-rate-rules/r-1"),
        (Method::DELETE, "/v2.0/qos/alias-minimum-packet-rate-rules/r-1"),
        (Method::POST, "/v2.0/agents/ag-1/dhcp-networks"),
        (Method::DELETE, "/v2.0/agents/ag-1/dhcp-networks/net-1"),
        (Method::POST, "/v2.0/agents/ag-1/l3-routers"),
        (Method::DELETE, "/v2.0/agents/ag-1/l3-routers/rtr-1"),
        (Method::GET, "/v2.0/local_ips/lip-1/port_associations"),
        (Method::POST, "/v2.0/local_ips/lip-1/port_associations"),
        (Method::GET, "/v2.0/local_ips/lip-1/port_associations/port-1"),
        (Method::DELETE, "/v2.0/local_ips/lip-1/port_associations/port-1"),
        (Method::GET, "/v2.0/metering/metering-label-rules"),
        (Method::POST, "/v2.0/metering/metering-label-rules"),
        (Method::GET, "/v2.0/metering/metering-label-rules/mlr-1"),
        (Method::DELETE, "/v2.0/metering/metering-label-rules/mlr-1"),
        (Method::PUT, "/v2.0/bgp-speakers/bs-1/add_bgp_peer"),
        (Method::PUT, "/v2.0/bgp-speakers/bs-1/remove_bgp_peer"),
        (Method::PUT, "/v2.0/bgp-speakers/bs-1/add_gateway_network"),
        (Method::PUT, "/v2.0/bgp-speakers/bs-1/remove_gateway_network"),
        (Method::GET, "/v2.0/bgp-speakers/bs-1/get_advertised_routes"),
    ];

    for (method, path) in mounted {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header("X-Auth-Token", "admin-token")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            resp.status() != StatusCode::NOT_FOUND
                && resp.status() != StatusCode::METHOD_NOT_ALLOWED
                && resp.status() != StatusCode::UNAUTHORIZED
                && resp.status() != StatusCode::FORBIDDEN,
            "mounted route {method} {path} unexpectedly returned {}",
            resp.status()
        );
    }
}

#[tokio::test]
async fn create_network_rejects_invalid_mtu_values_with_400() {
    let app = test_app();
    for bad_body in [
        r#"{"network":{"name":"bad","mtu":-1}}"#,
        r#"{"network":{"name":"bad","mtu":0}}"#,
        r#"{"network":{"name":"bad","mtu":67}}"#,
        r#"{"network":{"name":"bad","mtu":65536}}"#,
        r#"{"network":{"name":"bad","mtu":"not-a-number"}}"#,
        r#"{"network":{"name":"bad","mtu":true}}"#,
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v2.0/networks")
                    .header("X-Auth-Token", "admin-token")
                    .header("content-type", "application/json")
                    .body(Body::from(bad_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for body {bad_body}, got {}",
            resp.status()
        );
    }
}
