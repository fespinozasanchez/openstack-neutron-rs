use crate::{
    authz::{authenticate_and_enforce, resolve_public_endpoint, standard_headers},
    error::ApiError,
    extensions::all_extensions,
    state::SharedState,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use neutron_policy::PolicyTarget;
use serde_json::json;

pub async fn healthcheck(State(st): State<SharedState>) -> impl IntoResponse {
    if let Some(db) = &st.db {
        if db.health_check().await.is_err() {
            return (StatusCode::SERVICE_UNAVAILABLE, "DB UNAVAILABLE");
        }
    }
    (StatusCode::OK, "OK")
}

pub async fn versions(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let base = resolve_public_endpoint(&st.cfg, &headers);
    (
        StatusCode::OK,
        standard_headers(),
        Json(json!({
            "versions": [{
                "status": "CURRENT",
                "id": "v2.0",
                "links": [{
                    "href": format!("{base}/v2.0/"),
                    "rel": "self"
                }]
            }]
        })),
    )
}

pub async fn v2_root(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let base = resolve_public_endpoint(&st.cfg, &headers);
    let resources: Vec<_> = [
        ("subnet", "subnets"),
        ("subnetpool", "subnetpools"),
        ("address_scope", "address-scopes"),
        ("network", "networks"),
        ("segment", "segments"),
        ("network_segment_range", "network-segment-ranges"),
        ("network_ip_availability", "network-ip-availabilities"),
        ("availability_zone", "availability_zones"),
        ("auto_allocated_topology", "auto-allocated-topology"),
        ("port", "ports"),
        ("router", "routers"),
        ("floatingip", "floatingips"),
        ("floatingip_pool", "floatingip-pools"),
        ("security_group", "security-groups"),
        ("security_group_rule", "security-group-rules"),
        ("default_security_group_rule", "default-security-group-rules"),
        ("address_group", "address-groups"),
        ("quota", "quotas"),
        ("extension", "extensions"),
        ("agent", "agents"),
        ("service_provider", "service-providers"),
        ("flavor", "flavors"),
        ("service_profile", "service_profiles"),
        ("rbac_policy", "rbac-policies"),
        ("policy", "policies"),
        ("trunk", "trunks"),
        ("qos_policy", "qos/policies"),
        ("qos_rule_type", "qos/rule-types"),
        ("vpnservice", "vpn/vpnservices"),
        ("ikepolicy", "vpn/ikepolicies"),
        ("ipsecpolicy", "vpn/ipsecpolicies"),
        ("endpoint_group", "vpn/endpoint-groups"),
        ("ipsec_site_connection", "vpn/ipsec-site-connections"),
        ("local_ip", "local_ips"),
        ("ndp_proxy", "ndp_proxies"),
        ("log", "log/logs"),
        ("loggable_resource", "log/loggable-resources"),
        ("metering_label", "metering/metering-labels"),
        ("metering_label_rule", "metering/metering-label-rules"),
        ("bgp_speaker", "bgp-speakers"),
        ("bgp_peer", "bgp-peers"),
        ("firewall_group", "fwaas/firewall_groups"),
        ("firewall_policy", "fwaas/firewall_policies"),
        ("firewall_rule", "fwaas/firewall_rules"),
    ]
    .iter()
    .map(|(name, col)| {
        json!({
            "links": [{ "href": format!("{base}/v2.0/{col}"), "rel": "self" }],
            "name": name,
            "collection": col
        })
    })
    .collect();
    (
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "resources": resources })),
    )
}

pub async fn list_extensions(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_extension", &PolicyTarget::default()).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "extensions": all_extensions() })),
    ))
}

pub async fn get_extension(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(alias): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_extension", &PolicyTarget::default()).await?;
    let ext = all_extensions()
        .into_iter()
        .find(|e| e["alias"].as_str() == Some(alias.as_str()))
        .ok_or_else(|| ApiError::not_found(format!("Extension {alias}")))?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "extension": ext })),
    ))
}
