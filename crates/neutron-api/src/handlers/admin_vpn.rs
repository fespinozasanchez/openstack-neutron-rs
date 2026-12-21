use crate::{
    authz::{authenticate_and_enforce, standard_headers},
    error::ApiError,
    state::SharedState,
    views::{filter_json_list, fmt_ts, rbac_json},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use neutron_policy::PolicyTarget;
use serde_json::{Value, json};
use std::collections::HashMap;

// --- RBAC Policies ---

pub async fn list_rbac_policies(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_rbac_policy", &PolicyTarget::default()).await?;
    let pid = auth.identity.project_id.as_deref();
    let list: Vec<Value> = st
        .db()?
        .list_rbac_policies()
        .await?
        .into_iter()
        .filter(|p| auth.is_admin || Some(p.project_id.as_str()) == pid)
        .map(|p| rbac_json(&p))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "rbac_policies": filter_json_list(list, &params) })),
    ))
}

pub async fn get_rbac_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_rbac_policy", &PolicyTarget::default()).await?;
    let p = st
        .db()?
        .list_rbac_policies()
        .await?
        .into_iter()
        .find(|x| x.id == id)
        .ok_or_else(|| ApiError::not_found(format!("RBAC policy {id}")))?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "rbac_policy": rbac_json(&p) })),
    ))
}

pub async fn create_rbac_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_rbac_policy", &PolicyTarget::default()).await?;
    let req = body
        .get("rbac_policy")
        .ok_or_else(|| ApiError::bad_request("Missing 'rbac_policy' body"))?;
    let p = st
        .db()?
        .create_rbac_policy(
            auth.project_id()?,
            req["object_type"].as_str().unwrap_or("network"),
            req["object_id"]
                .as_str()
                .ok_or_else(|| ApiError::bad_request("Missing object_id"))?,
            req["action"].as_str().unwrap_or("access_as_shared"),
            req["target_tenant"].as_str().unwrap_or("*"),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "rbac_policy": rbac_json(&p) })),
    ))
}

pub async fn delete_rbac_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_rbac_policy", &PolicyTarget::default()).await?;
    st.db()?.delete_rbac_policy(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Quotas ---

fn merge_quotas(defaults: &neutron_config::QuotaDefaults, overrides: &HashMap<String, i32>) -> Value {
    let g = |k: &str, def: i32| *overrides.get(k).unwrap_or(&def);
    json!({
        "network": g("network", defaults.network),
        "subnet": g("subnet", defaults.subnet),
        "subnetpool": g("subnetpool", defaults.subnetpool),
        "port": g("port", defaults.port),
        "router": g("router", defaults.router),
        "floatingip": g("floatingip", defaults.floatingip),
        "security_group": g("security_group", defaults.security_group),
        "security_group_rule": g("security_group_rule", defaults.security_group_rule),
        "rbac_policy": g("rbac_policy", defaults.rbac_policy),
        "trunk": g("trunk", defaults.trunk)
    })
}

pub async fn list_quotas(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_quota", &PolicyTarget::default()).await?;
    let all = st.db()?.list_all_quotas().await?;
    let list: Vec<Value> = all
        .into_iter()
        .map(|(pid, ov)| {
            let mut q = merge_quotas(&st.cfg.quota_defaults, &ov);
            if let Some(m) = q.as_object_mut() {
                m.insert("tenant_id".into(), json!(pid));
                m.insert("project_id".into(), json!(pid));
            }
            q
        })
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "quotas": list })),
    ))
}

pub async fn get_quota(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_quota", &PolicyTarget::default()).await?;
    let ov = st.db()?.get_project_quotas(&project_id).await?;
    let q = merge_quotas(&st.cfg.quota_defaults, &ov);
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "quota": q })),
    ))
}

pub async fn get_default_quota(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(_project_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_quota", &PolicyTarget::default()).await?;
    let q = merge_quotas(&st.cfg.quota_defaults, &HashMap::new());
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "quota": q })),
    ))
}

pub async fn get_quota_details(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_quota", &PolicyTarget::default()).await?;
    let ov = st.db()?.get_project_quotas(&project_id).await?;
    let used = st.db()?.get_project_usage(&project_id).await?;
    let q = merge_quotas(&st.cfg.quota_defaults, &ov);
    let mut details = serde_json::Map::new();
    if let Some(m) = q.as_object() {
        for (k, v) in m {
            details.insert(
                k.clone(),
                json!({
                    "limit": v,
                    "used": used.get(k).copied().unwrap_or(0),
                    "reserved": 0
                }),
            );
        }
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "quota": Value::Object(details) })),
    ))
}

pub async fn update_quota(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_quota", &PolicyTarget::default()).await?;
    let req = body
        .get("quota")
        .and_then(|v| v.as_object())
        .ok_or_else(|| ApiError::bad_request("Missing 'quota' body"))?;
    let mut updates = HashMap::new();
    for (k, v) in req {
        if let Some(n) = v.as_i64() {
            updates.insert(k.clone(), n as i32);
        }
    }
    let ov = st.db()?.update_project_quotas(&project_id, &updates).await?;
    let q = merge_quotas(&st.cfg.quota_defaults, &ov);
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "quota": q })),
    ))
}

pub async fn delete_quota(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_quota", &PolicyTarget::default()).await?;
    st.db()?.delete_project_quotas(&project_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Agents (MariaDB agents + live OVN SB Chassis & Metadata agents) ---

pub async fn list_agents(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_agent", &PolicyTarget::default()).await?;
    let mut out = Vec::new();
    for a in st.db()?.list_db_agents().await? {
        out.push(json!({
            "id": a.id,
            "agent_type": a.agent_type,
            "binary": a.binary,
            "topic": a.topic,
            "host": a.host,
            "admin_state_up": a.admin_state_up,
            "alive": a.alive,
            "created_at": fmt_ts(a.created_at),
            "started_at": fmt_ts(a.started_at),
            "heartbeat_timestamp": fmt_ts(a.heartbeat_timestamp),
            "description": a.description,
            "configurations": a.configurations,
            "availability_zone": a.availability_zone,
            "resources_synced": a.resources_synced
        }));
    }
    for oa in st.ovn.list_sb_agents().await.unwrap_or_default() {
        out.push(json!({
            "id": oa.id,
            "agent_type": oa.agent_type,
            "binary": oa.binary,
            "topic": oa.topic,
            "host": oa.host,
            "admin_state_up": oa.admin_state_up,
            "alive": oa.alive,
            "created_at": oa.created_at.format("%Y-%m-%d %H:%M:%S").to_string(),
            "started_at": oa.created_at.format("%Y-%m-%d %H:%M:%S").to_string(),
            "heartbeat_timestamp": oa.heartbeat_timestamp.format("%Y-%m-%d %H:%M:%S").to_string(),
            "description": oa.description,
            "configurations": oa.configurations,
            "availability_zone": oa.availability_zone,
            "resources_synced": true
        }));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "agents": filter_json_list(out, &params) })),
    ))
}

pub async fn get_agent(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_agent", &PolicyTarget::default()).await?;
    for a in st.db()?.list_db_agents().await? {
        if a.id == id {
            return Ok((
                StatusCode::OK,
                standard_headers(),
                Json(json!({ "agent": a })),
            ));
        }
    }
    for oa in st.ovn.list_sb_agents().await.unwrap_or_default() {
        if oa.id == id {
            return Ok((
                StatusCode::OK,
                standard_headers(),
                Json(json!({ "agent": oa })),
            ));
        }
    }
    Err(ApiError::not_found(format!("Agent {id}")))
}

// --- DHCP & L3 Agent Scheduler endpoints (OVN handles DHCP & L3 natively) ---

pub async fn list_network_dhcp_agents(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(_network_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_agent", &PolicyTarget::default()).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "agents": [] }))))
}

pub async fn list_agent_dhcp_networks(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(_agent_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_agent", &PolicyTarget::default()).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "networks": [] }))))
}

pub async fn list_router_l3_agents(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(_router_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_agent", &PolicyTarget::default()).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "agents": [] }))))
}

pub async fn list_agent_l3_routers(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(_agent_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_agent", &PolicyTarget::default()).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "routers": [] }))))
}

// --- Service Providers, Flavors, Service Profiles ---

pub async fn list_service_providers(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_service_provider", &PolicyTarget::default()).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({
            "service_providers": [
                { "service_type": "VPN", "name": "strongswan", "default": true },
                { "service_type": "L3_ROUTER_NAT", "name": "ovn", "default": true }
            ]
        })),
    ))
}

pub async fn list_flavors(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_flavor", &PolicyTarget::default()).await?;
    let list = st.db()?.list_flavors().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "flavors": list })),
    ))
}

pub async fn list_service_profiles(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_service_profile", &PolicyTarget::default()).await?;
    let list = st.db()?.list_service_profiles().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "service_profiles": list })),
    ))
}

// --- VPNaaS ---

pub async fn list_vpnservices(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_vpnservice", &PolicyTarget::default()).await?;
    let list = st.db()?.list_vpnservices().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "vpnservices": list })),
    ))
}

pub async fn create_vpnservice(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_vpnservice", &PolicyTarget::default()).await?;
    let req = body
        .get("vpnservice")
        .ok_or_else(|| ApiError::bad_request("Missing 'vpnservice' body"))?;
    let v = st
        .db()?
        .create_vpnservice(
            auth.project_id()?,
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            req["router_id"]
                .as_str()
                .ok_or_else(|| ApiError::bad_request("Missing router_id"))?,
            req["subnet_id"].as_str(),
            req["admin_state_up"].as_bool().unwrap_or(true),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "vpnservice": v })),
    ))
}

pub async fn delete_vpnservice(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_vpnservice", &PolicyTarget::default()).await?;
    st.db()?.delete_vpnservice(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_ikepolicies(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_ikepolicy", &PolicyTarget::default()).await?;
    let list = st.db()?.list_ikepolicies().await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "ikepolicies": list }))))
}

pub async fn list_ipsecpolicies(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_ipsecpolicy", &PolicyTarget::default()).await?;
    let list = st.db()?.list_ipsecpolicies().await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "ipsecpolicies": list }))))
}

pub async fn list_ipsec_site_connections(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_ipsec_site_connection", &PolicyTarget::default()).await?;
    let list = st.db()?.list_ipsec_site_connections().await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "ipsec_site_connections": list }))))
}

pub async fn list_vpn_endpoint_groups(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_endpoint_group", &PolicyTarget::default()).await?;
    let list = st.db()?.list_vpn_endpoint_groups().await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "endpoint_groups": list }))))
}

// --- Advanced Neutron Extensions ---

pub async fn list_local_ips(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_local_ip", &PolicyTarget::default()).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "local_ips": st.db()?.list_local_ips().await? }))))
}

pub async fn list_ndp_proxies(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_ndp_proxy", &PolicyTarget::default()).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "ndp_proxies": st.db()?.list_ndp_proxies().await? }))))
}

pub async fn list_logs(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_log", &PolicyTarget::default()).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "logs": st.db()?.list_logs().await? }))))
}

pub async fn list_loggable_resources(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_log", &PolicyTarget::default()).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "loggable_resources": [{ "type": "security_group" }] })),
    ))
}

pub async fn list_metering_labels(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_metering_label", &PolicyTarget::default()).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "metering_labels": st.db()?.list_metering_labels().await? }))))
}

pub async fn list_bgp_speakers(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_bgp_speaker", &PolicyTarget::default()).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "bgp_speakers": st.db()?.list_bgp_speakers().await? }))))
}

pub async fn list_bgp_peers(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_bgp_peer", &PolicyTarget::default()).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "bgp_peers": st.db()?.list_bgp_peers().await? }))))
}

// --- Standard-Attr Tags (for ALL taggable Neutron resources) ---

fn map_resource_to_table(res: &str) -> Result<&'static str, ApiError> {
    match res {
        "networks" => Ok("networks"),
        "subnets" => Ok("subnets"),
        "subnetpools" => Ok("subnetpools"),
        "ports" => Ok("ports"),
        "security-groups" => Ok("securitygroups"),
        "routers" => Ok("routers"),
        "floatingips" => Ok("floatingips"),
        "policies" => Ok("qos_policies"),
        "trunks" => Ok("trunks"),
        "network-segment-ranges" => Ok("network_segment_ranges"),
        "address-groups" => Ok("address_groups"),
        _ => Err(ApiError::not_found(format!("Unknown tag resource {res}"))),
    }
}

pub async fn list_resource_tags(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((res, id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_tag", &PolicyTarget::default()).await?;
    let tbl = map_resource_to_table(&res)?;
    let std_id = st.db()?.resolve_standard_attr_id(tbl, &id).await?;
    let tags = st.db()?.list_tags(std_id).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "tags": tags }))))
}

pub async fn replace_resource_tags(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((res, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_tag", &PolicyTarget::default()).await?;
    let tbl = map_resource_to_table(&res)?;
    let std_id = st.db()?.resolve_standard_attr_id(tbl, &id).await?;
    let tags: Vec<String> = body["tags"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let out = st.db()?.replace_tags(std_id, &tags).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "tags": out }))))
}

pub async fn add_resource_tag(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((res, id, tag)): Path<(String, String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_tag", &PolicyTarget::default()).await?;
    let tbl = map_resource_to_table(&res)?;
    let std_id = st.db()?.resolve_standard_attr_id(tbl, &id).await?;
    st.db()?.add_tag(std_id, &tag).await?;
    Ok((StatusCode::CREATED, standard_headers()))
}

pub async fn check_resource_tag(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((res, id, tag)): Path<(String, String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_tag", &PolicyTarget::default()).await?;
    let tbl = map_resource_to_table(&res)?;
    let std_id = st.db()?.resolve_standard_attr_id(tbl, &id).await?;
    let tags = st.db()?.list_tags(std_id).await?;
    if tags.iter().any(|t| t == &tag) {
        Ok((StatusCode::NO_CONTENT, standard_headers()))
    } else {
        Err(ApiError::not_found(format!("Tag {tag}")))
    }
}

pub async fn delete_resource_tag(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((res, id, tag)): Path<(String, String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_tag", &PolicyTarget::default()).await?;
    let tbl = map_resource_to_table(&res)?;
    let std_id = st.db()?.resolve_standard_attr_id(tbl, &id).await?;
    st.db()?.remove_tag(std_id, &tag).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn delete_all_resource_tags(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((res, id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_tag", &PolicyTarget::default()).await?;
    let tbl = map_resource_to_table(&res)?;
    let std_id = st.db()?.resolve_standard_attr_id(tbl, &id).await?;
    st.db()?.remove_all_tags(std_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}
