use crate::{
    authz::{authenticate_and_enforce, standard_headers},
    error::ApiError,
    handlers::{
        ports::build_ovn_port_spec,
        routers::{build_router_interface_spec, routes_to_ovn_specs},
    },
    state::SharedState,
    views::{db_agent_json, filter_json_list, network_json, ovn_agent_json, rbac_json, router_json},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use neutron_db::{HostRoute, Ml2AllocationConfig};
use neutron_policy::PolicyTarget;
use serde_json::{Value, json};
use std::collections::HashMap;
use tracing::{error, warn};

const VPN_TRANSIT_NETWORK_PREFIX: &str = "vpn-transit-network-";
const VPN_TRANSIT_SUBNET_PREFIX: &str = "vpn-transit-subnet-";
const VPN_TRANSIT_PORT_PREFIX: &str = "vpn-ns-";
const VPN_GW_PORT_PREFIX: &str = "vpn-gw-";
const VPN_TRANSIT_LIP: &str = "169.254.0.1";
const VPN_TRANSIT_RIP: &str = "169.254.0.2";
const VPN_TRANSIT_CIDR: &str = "169.254.0.0/28";
const DEVICE_OWNER_VPN_ROUTER_GW: &str = "network:vpn_router_gateway";
const DEVICE_OWNER_VPN_TRANSIT_NETWORK: &str = "network:vpn_transit_network";

fn json_owner_matches(auth: &crate::authz::RequestAuth, item: &Value) -> bool {
    let owner = item["project_id"]
        .as_str()
        .or_else(|| item["tenant_id"].as_str())
        .unwrap_or_default();
    auth.is_owner(owner)
}

// --- RBAC Policies ---

pub async fn list_rbac_policies(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_rbac_policy", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_rbac_policies()
        .await?
        .into_iter()
        .filter(|p| auth.is_owner(&p.project_id))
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
    let auth = authenticate_and_enforce(&st, &headers, "get_rbac_policy", &PolicyTarget::default()).await?;
    let p = st.db()?.get_rbac_policy(&id).await?;
    if !auth.is_owner(&p.project_id) {
        return Err(ApiError::not_found(format!("RBAC policy {id}")));
    }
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
    let object_type = req["object_type"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("Missing rbac_policy.object_type"))?;
    let object_id = req["object_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("Missing object_id"))?;
    let action = req["action"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("Missing rbac_policy.action"))?;
    let target_project = req["target_project"]
        .as_str()
        .or_else(|| req["target_tenant"].as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::bad_request("Missing rbac_policy.target_project (or target_tenant)")
        })?;
    let p = st
        .db()?
        .create_rbac_policy(req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?), object_type, object_id, action, target_project)
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "rbac_policy": rbac_json(&p) })),
    ))
}

pub async fn update_rbac_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_rbac_policy", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_rbac_policy(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update RBAC policy"));
    }
    let req = body
        .get("rbac_policy")
        .ok_or_else(|| ApiError::bad_request("Missing 'rbac_policy' body"))?;
    let target = req["target_project"]
        .as_str()
        .or_else(|| req["target_tenant"].as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::bad_request("Missing rbac_policy.target_project (or target_tenant)")
        })?;
    let p = st.db()?.update_rbac_policy(&id, target).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "rbac_policy": rbac_json(&p) })),
    ))
}

pub async fn delete_rbac_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_rbac_policy", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_rbac_policy(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete RBAC policy"));
    }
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
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_quota", &PolicyTarget::default()).await?;
    let all = st.db()?.list_all_quotas().await?;
    let list: Vec<Value> = all
        .into_iter()
        .filter(|(pid, _)| auth.is_owner(pid))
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
        Json(json!({ "quotas": filter_json_list(list, &params) })),
    ))
}

pub async fn get_quota(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_quota", &PolicyTarget::default()).await?;
    if !auth.is_owner(&project_id) {
        return Err(ApiError::forbidden("Not allowed to view quotas for another project"));
    }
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
    let auth = authenticate_and_enforce(&st, &headers, "get_quota", &PolicyTarget::default()).await?;
    if !auth.is_owner(&project_id) {
        return Err(ApiError::forbidden("Not allowed to view quota details for another project"));
    }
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
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_agent", &PolicyTarget::default()).await?;
    let mut out = Vec::new();
    for a in st.db()?.list_db_agents().await? {
        out.push(db_agent_json(&a));
    }
    for oa in st.ovn.list_sb_agents().await.unwrap_or_default() {
        out.push(ovn_agent_json(&oa));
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
                Json(json!({ "agent": db_agent_json(&a) })),
            ));
        }
    }
    for oa in st.ovn.list_sb_agents().await.unwrap_or_default() {
        if oa.id == id {
            return Ok((
                StatusCode::OK,
                standard_headers(),
                Json(json!({ "agent": ovn_agent_json(&oa) })),
            ));
        }
    }
    Err(ApiError::not_found(format!("Agent {id}")))
}

pub async fn update_agent(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_agent", &PolicyTarget::default()).await?;
    let req = body
        .get("agent")
        .ok_or_else(|| ApiError::bad_request("Missing 'agent' body"))?;
    let a = st
        .db()?
        .update_db_agent(&id, req["admin_state_up"].as_bool(), req["description"].as_str())
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "agent": db_agent_json(&a) })),
    ))
}

pub async fn delete_agent(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_agent", &PolicyTarget::default()).await?;
    st.db()?.delete_db_agent(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- DHCP & L3 Agent Scheduler endpoints ---

pub async fn list_network_dhcp_agents(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(network_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_agent", &PolicyTarget::default()).await?;
    let mut out = Vec::new();
    if let Ok(db) = st.db() {
        let ids = db.list_network_dhcp_agent_ids(&network_id).await.unwrap_or_default();
        if !ids.is_empty() {
            for a in db.list_db_agents().await.unwrap_or_default() {
                if ids.iter().any(|x| x == &a.id) {
                    out.push(db_agent_json(&a));
                }
            }
        }
    }
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "agents": out }))))
}

pub async fn list_agent_dhcp_networks(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_agent", &PolicyTarget::default()).await?;
    let mut out = Vec::new();
    if let Ok(db) = st.db() {
        let ids = db.list_agent_dhcp_network_ids(&agent_id).await.unwrap_or_default();
        if !ids.is_empty() {
            for n in db.list_networks().await.unwrap_or_default() {
                if ids.iter().any(|x| x == &n.id) {
                    out.push(network_json(&n, &st.cfg.default_availability_zones));
                }
            }
        }
    }
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "networks": out }))))
}

pub async fn add_network_to_dhcp_agent(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "create_dhcp-network", &PolicyTarget::default()).await?;
    let network_id = body["network_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing 'network_id'"))?;
    st.db()?.add_network_to_dhcp_agent(&agent_id, network_id).await?;
    Ok((StatusCode::CREATED, standard_headers(), Json(json!({}))))
}

pub async fn remove_network_from_dhcp_agent(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((agent_id, network_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_dhcp-network", &PolicyTarget::default()).await?;
    st.db()?.remove_network_from_dhcp_agent(&agent_id, &network_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_router_l3_agents(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(router_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_agent", &PolicyTarget::default()).await?;
    let mut out = Vec::new();
    if let Ok(db) = st.db() {
        let ids = db.list_router_l3_agent_ids(&router_id).await.unwrap_or_default();
        if !ids.is_empty() {
            for a in db.list_db_agents().await.unwrap_or_default() {
                if ids.iter().any(|x| x == &a.id) {
                    out.push(db_agent_json(&a));
                }
            }
        }
    }
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "agents": out }))))
}

pub async fn list_agent_l3_routers(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_agent", &PolicyTarget::default()).await?;
    let mut out = Vec::new();
    if let Ok(db) = st.db() {
        let ids = db.list_agent_l3_router_ids(&agent_id).await.unwrap_or_default();
        if !ids.is_empty() {
            for r in db.list_routers().await.unwrap_or_default() {
                if ids.iter().any(|x| x == &r.id) {
                    out.push(router_json(&r, &st.cfg.default_availability_zones));
                }
            }
        }
    }
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "routers": out }))))
}

pub async fn add_router_to_l3_agent(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "create_l3-router", &PolicyTarget::default()).await?;
    let router_id = body["router_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing 'router_id'"))?;
    st.db()?.add_router_to_l3_agent(&agent_id, router_id).await?;
    Ok((StatusCode::CREATED, standard_headers(), Json(json!({}))))
}

pub async fn remove_router_from_l3_agent(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((agent_id, router_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_l3-router", &PolicyTarget::default()).await?;
    st.db()?.remove_router_from_l3_agent(&agent_id, &router_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Service Providers, Flavors, Service Profiles ---

fn parse_service_providers(configured: &[String]) -> Vec<Value> {
    if configured.is_empty() {
        return vec![
            json!({ "service_type": "VPN", "name": "strongswan", "default": true }),
            json!({ "service_type": "L3_ROUTER_NAT", "name": "ovn", "default": true }),
        ];
    }
    configured
        .iter()
        .filter_map(|raw| {
            let parts: Vec<&str> = raw.split(':').collect();
            if parts.len() < 2 {
                return None;
            }
            let is_default = parts
                .get(3)
                .map(|s| s.eq_ignore_ascii_case("default"))
                .unwrap_or(false);
            Some(json!({
                "service_type": parts[0].trim(),
                "name": parts[1].trim(),
                "default": is_default
            }))
        })
        .collect()
}

pub async fn list_service_providers(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_service_provider", &PolicyTarget::default()).await?;
    let providers = parse_service_providers(&st.cfg.service_providers);
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "service_providers": filter_json_list(providers, &params) })),
    ))
}

pub async fn list_flavors(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_flavor", &PolicyTarget::default()).await?;
    let list = st.db()?.list_flavors().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "flavors": filter_json_list(list, &params) })),
    ))
}

pub async fn get_flavor(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_flavor", &PolicyTarget::default()).await?;
    let item = st.db()?.get_flavor(&id).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "flavor": item }))))
}

pub async fn create_flavor(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "create_flavor", &PolicyTarget::default()).await?;
    let req = body
        .get("flavor")
        .ok_or_else(|| ApiError::bad_request("Missing 'flavor' body"))?;
    let service_type = req["service_type"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing flavor.service_type"))?;
    let item = st
        .db()?
        .create_flavor(
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            service_type,
            req["enabled"].as_bool().unwrap_or(true),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "flavor": item })),
    ))
}

pub async fn update_flavor(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_flavor", &PolicyTarget::default()).await?;
    let req = body
        .get("flavor")
        .ok_or_else(|| ApiError::bad_request("Missing 'flavor' body"))?;
    let item = st
        .db()?
        .update_flavor(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["enabled"].as_bool(),
        )
        .await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "flavor": item }))))
}

pub async fn delete_flavor(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_flavor", &PolicyTarget::default()).await?;
    st.db()?.delete_flavor(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn associate_flavor_service_profile(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(flavor_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(
        &st,
        &headers,
        "create_flavor_service_profile",
        &PolicyTarget::default(),
    )
    .await?;
    let sp_id = body
        .get("service_profile")
        .and_then(|v| v.get("id"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError::bad_request("Missing service_profile.id"))?;
    let item = st
        .db()?
        .associate_flavor_service_profile(&flavor_id, sp_id)
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "service_profile": item })),
    ))
}

pub async fn get_flavor_service_profile(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((flavor_id, profile_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_flavor", &PolicyTarget::default()).await?;
    let fl = st.db()?.get_flavor(&flavor_id).await?;
    let exists = fl
        .get("service_profiles")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().any(|x| x.as_str() == Some(profile_id.as_str())))
        .unwrap_or(false);
    if !exists {
        return Err(ApiError::not_found(format!(
            "ServiceProfile {profile_id} on Flavor {flavor_id}"
        )));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({
            "service_profile": {
                "flavor_id": flavor_id,
                "service_profile_id": profile_id,
            }
        })),
    ))
}

pub async fn disassociate_flavor_service_profile(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((flavor_id, profile_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(
        &st,
        &headers,
        "delete_flavor_service_profile",
        &PolicyTarget::default(),
    )
    .await?;
    st.db()?
        .disassociate_flavor_service_profile(&flavor_id, &profile_id)
        .await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_service_profiles(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_service_profile", &PolicyTarget::default()).await?;
    let list = st.db()?.list_service_profiles().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "service_profiles": filter_json_list(list, &params) })),
    ))
}

pub async fn get_service_profile(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_service_profile", &PolicyTarget::default()).await?;
    let item = st.db()?.get_service_profile(&id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "service_profile": item })),
    ))
}

pub async fn create_service_profile(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "create_service_profile", &PolicyTarget::default()).await?;
    let req = body
        .get("service_profile")
        .ok_or_else(|| ApiError::bad_request("Missing 'service_profile' body"))?;
    let driver = req["driver"].as_str().unwrap_or("");
    let item = st
        .db()?
        .create_service_profile(
            req["description"].as_str().unwrap_or(""),
            driver,
            req["enabled"].as_bool().unwrap_or(true),
            req["metainfo"].as_str().unwrap_or(""),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "service_profile": item })),
    ))
}

pub async fn update_service_profile(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_service_profile", &PolicyTarget::default()).await?;
    let req = body
        .get("service_profile")
        .ok_or_else(|| ApiError::bad_request("Missing 'service_profile' body"))?;
    let item = st
        .db()?
        .update_service_profile(
            &id,
            req["description"].as_str(),
            req["enabled"].as_bool(),
            req["metainfo"].as_str(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "service_profile": item })),
    ))
}

pub async fn delete_service_profile(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_service_profile", &PolicyTarget::default()).await?;
    st.db()?.delete_service_profile(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- VPNaaS ---

pub async fn list_vpnservices(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_vpnservice", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_vpnservices()
        .await?
        .into_iter()
        .filter(|v| json_owner_matches(&auth, v))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "vpnservices": filter_json_list(list, &params) })),
    ))
}

pub async fn get_vpnservice(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_vpnservice", &PolicyTarget::default()).await?;
    let v = st.db()?.get_vpnservice(&id).await?;
    if !json_owner_matches(&auth, &v) {
        return Err(ApiError::not_found(format!("VPNService {id}")));
    }
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "vpnservice": v }))))
}

/// Picks a live OVN gateway chassis host to bind VPN gateway/transit ports
/// (1:1 with `BaseOvnIPsecVPNDriver._setup` scheduling).
async fn pick_vpn_agent_host(st: &SharedState) -> Option<String> {
    if !st.ml2.is_ovn_enabled() {
        return None;
    }
    let agents = st.ovn.list_sb_agents().await.ok()?;
    let gw = agents.iter().find(|a| {
        a.alive
            && a.configurations
                .get("ovn-cms-options")
                .and_then(Value::as_str)
                .map(|s| s.contains("enable-chassis-as-gw"))
                .unwrap_or(false)
    });
    gw.or_else(|| agents.iter().find(|a| a.alive))
        .map(|a| a.host.clone())
}

/// Ensures `vpn_ext_gws`, dedicated `vpn-gw-*`, `vpn-transit-network-*`,
/// `vpn-transit-subnet-*`, router interface, and `vpn-ns-*` exist in DB + OVN NB.
async fn setup_vpn_gateway(
    st: &SharedState,
    project_id: &str,
    router_id: &str,
) -> Result<(), ApiError> {
    let db = st.db()?;
    if let Some(existing) = db.get_vpn_ext_gw_by_router_id(router_id).await? {
        if existing.status == "ACTIVE"
            && existing.gw_port_id.is_some()
            && existing.transit_port_id.is_some()
        {
            return Ok(());
        }
        return Err(ApiError::conflict(format!(
            "VPN gateway for router {router_id} is in state {}",
            existing.status
        )));
    }
    let router = db.get_router(router_id).await?;
    let ext_net_id = router
        .external_gateway_info
        .as_ref()
        .and_then(|g| g.get("network_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request(format!("Router {router_id} has no external gateway")))?
        .to_string();

    let agent_host = pick_vpn_agent_host(st).await;
    let host_ref = agent_host.as_deref();
    let _ = db.create_vpn_ext_gw(project_id, router_id, "PENDING_CREATE").await?;

    let setup_res: Result<(String, String, String, String), ApiError> = async {
        // 1. Dedicated external VPN gateway port (`vpn-gw-{router_id}`).
        let gw_port = db
            .create_port(
                "",
                &ext_net_id,
                &format!("{VPN_GW_PORT_PREFIX}{router_id}"),
                "VPN gateway port",
                None,
                true,
                router_id,
                DEVICE_OWNER_VPN_ROUTER_GW,
                None,
                Some(&[]),
                Some(false),
                host_ref,
                None,
                None,
                &[],
            )
            .await?;
        if st.ml2.is_ovn_enabled() {
            let spec = build_ovn_port_spec(st, &gw_port).await;
            st.ovn.sync_port_create(&spec).await?;
        }
        db.update_vpn_ext_gw(router_id, "PENDING_CREATE", Some(&gw_port.id), None, None, None)
            .await?;

        // 2. Transit network (`vpn-transit-network-{router_id}`).
        let ml2_cfg = Ml2AllocationConfig {
            type_drivers: &st.cfg.type_drivers,
            flat_networks: &st.cfg.flat_networks,
            network_vlan_ranges: &st.cfg.network_vlan_ranges,
            geneve_vni_ranges: &st.cfg.geneve_vni_ranges,
            vxlan_vni_ranges: &st.cfg.vxlan_vni_ranges,
            gre_tunnel_id_ranges: &st.cfg.gre_tunnel_id_ranges,
        };
        let net_type = st
            .cfg
            .tenant_network_types
            .first()
            .map(String::as_str)
            .unwrap_or("geneve");
        let transit_net = db
            .create_network(
                "",
                &format!("{VPN_TRANSIT_NETWORK_PREFIX}{router_id}"),
                "VPN transit network",
                true,
                false,
                false,
                1442,
                false,
                net_type,
                None,
                None,
                None,
                None,
                &ml2_cfg,
            )
            .await?;
        if st.ml2.is_ovn_enabled() {
            let seg = transit_net.segments.first();
            st.ovn
                .sync_network_create(
                    &transit_net.id,
                    &transit_net.name,
                    seg.map(|s| s.network_type.as_str()),
                    seg.and_then(|s| s.physical_network.as_deref()),
                    seg.and_then(|s| s.segmentation_id),
                )
                .await?;
        }
        db.update_vpn_ext_gw(
            router_id,
            "PENDING_CREATE",
            None,
            None,
            Some(&transit_net.id),
            None,
        )
        .await?;

        // 3. Transit subnet (`169.254.0.0/28`, gw `169.254.0.1`, owned by project).
        let transit_sub = db
            .create_subnet(
                project_id,
                &transit_net.id,
                &format!("{VPN_TRANSIT_SUBNET_PREFIX}{router_id}"),
                "VPN transit subnet",
                4,
                VPN_TRANSIT_CIDR,
                Some(VPN_TRANSIT_LIP),
                false,
                None,
                &[],
                &[],
                None,
            )
            .await?;
        db.update_vpn_ext_gw(
            router_id,
            "PENDING_CREATE",
            None,
            None,
            None,
            Some(&transit_sub.id),
        )
        .await?;

        // 4. Attach transit subnet to router.
        let iface = db
            .add_router_interface(router_id, Some(&transit_sub.id), None)
            .await?;
        if st.ml2.is_ovn_enabled()
            && let Some(pid) = iface["port_id"].as_str()
            && let Some(spec) = build_router_interface_spec(st, router_id, pid).await
        {
            st.ovn.sync_router_interface_add(&spec).await?;
        }

        // 5. Transit namespace port (`vpn-ns-{router_id}` at `169.254.0.2`).
        let fixed_ips = [json!({ "subnet_id": transit_sub.id, "ip_address": VPN_TRANSIT_RIP })];
        let transit_port = db
            .create_port(
                "",
                &transit_net.id,
                &format!("{VPN_TRANSIT_PORT_PREFIX}{router_id}"),
                "VPN transit port",
                None,
                true,
                &transit_sub.id,
                DEVICE_OWNER_VPN_TRANSIT_NETWORK,
                Some(&fixed_ips),
                Some(&[]),
                Some(false),
                host_ref,
                None,
                None,
                &[],
            )
            .await?;
        if st.ml2.is_ovn_enabled() {
            let spec = build_ovn_port_spec(st, &transit_port).await;
            st.ovn.sync_port_create(&spec).await?;
        }

        Ok((gw_port.id, transit_port.id, transit_net.id, transit_sub.id))
    }
    .await;

    match setup_res {
        Ok((gw_pid, t_pid, t_nid, t_sid)) => {
            db.update_vpn_ext_gw(
                router_id,
                "ACTIVE",
                Some(&gw_pid),
                Some(&t_pid),
                Some(&t_nid),
                Some(&t_sid),
            )
            .await?;
            Ok(())
        }
        Err(e) => {
            error!(router_id = %router_id, error = ?e, "VPN gateway setup failed; marking ERROR and cleaning up");
            let _ = cleanup_vpn_gateway(st, router_id).await;
            Err(e)
        }
    }
}

async fn cleanup_vpn_gateway(st: &SharedState, router_id: &str) -> Result<(), ApiError> {
    let db = st.db()?;
    let Some(gw) = db.get_vpn_ext_gw_by_router_id(router_id).await? else {
        return Ok(());
    };
    if let Some(ref pid) = gw.transit_port_id {
        if st.ml2.is_ovn_enabled()
            && let Some(ref nid) = gw.transit_network_id
        {
            let _ = st.ovn.sync_port_delete(pid, nid).await;
        }
        let _ = db.delete_port(pid).await;
    }
    if let Some(ref sid) = gw.transit_subnet_id {
        if let Ok(removed) = db.remove_router_interface(router_id, Some(sid), None).await
            && st.ml2.is_ovn_enabled()
            && let Some(pid) = removed["port_id"].as_str()
            && let Some(ref nid) = gw.transit_network_id
        {
            let _ = st.ovn.sync_router_interface_remove(router_id, pid, nid).await;
        }
        let _ = db.delete_subnet(sid).await;
    }
    if let Some(ref nid) = gw.transit_network_id {
        if st.ml2.is_ovn_enabled() {
            let _ = st.ovn.sync_network_delete(nid).await;
        }
        let _ = db.delete_network(nid).await;
    }
    if let Some(ref pid) = gw.gw_port_id {
        if let Ok(p) = db.get_port(pid).await {
            if st.ml2.is_ovn_enabled() {
                let _ = st.ovn.sync_port_delete(&p.id, &p.network_id).await;
            }
            let _ = db.delete_port(&p.id).await;
        }
    }
    let _ = db.delete_vpn_ext_gw(router_id).await;
    Ok(())
}

async fn sync_vpn_static_routes(st: &SharedState, router_id: &str) {
    let Ok(db) = st.db() else { return };
    let Ok(cur) = db.get_router(router_id).await else {
        return;
    };
    let peer_cidrs = db.list_peer_cidrs_for_router(router_id).await.unwrap_or_default();
    let mut routes: Vec<HostRoute> = cur
        .routes
        .into_iter()
        .filter(|r| r.nexthop != VPN_TRANSIT_RIP)
        .collect();
    for cidr in peer_cidrs {
        routes.push(HostRoute {
            destination: cidr,
            nexthop: VPN_TRANSIT_RIP.to_string(),
        });
    }
    match db
        .update_router(router_id, None, None, None, Some(&routes), None)
        .await
    {
        Ok(updated) => {
            if st.ml2.is_ovn_enabled() {
                let specs = routes_to_ovn_specs(&updated.routes);
                if let Err(e) = st.ovn.sync_router_static_routes(router_id, &specs).await {
                    error!(router_id = %router_id, error = %e, "OVN sync_router_static_routes failed for VPN");
                }
            }
        }
        Err(e) => {
            warn!(router_id = %router_id, error = %e, "Failed updating router static routes for VPN");
        }
    }
}

const ALLOWED_VPN_AUTH_ALGORITHMS: &[&str] = &[
    "sha256", "sha384", "sha512", "aes-xcbc", "aes-cmac",
];

const ALLOWED_VPN_ENC_ALGORITHMS: &[&str] = &[
    "aes-128", "aes-192", "aes-256",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "aes-128-ccm-8", "aes-192-ccm-8", "aes-256-ccm-8",
    "aes-128-ccm-12", "aes-192-ccm-12", "aes-256-ccm-12",
    "aes-128-ccm-16", "aes-192-ccm-16", "aes-256-ccm-16",
    "aes-128-gcm-8", "aes-192-gcm-8", "aes-256-gcm-8",
    "aes-128-gcm-12", "aes-192-gcm-12", "aes-256-gcm-12",
    "aes-128-gcm-16", "aes-192-gcm-16", "aes-256-gcm-16",
];

fn validate_vpn_algorithms(auth: &str, enc: &str) -> Result<(), ApiError> {
    if !ALLOWED_VPN_AUTH_ALGORITHMS.contains(&auth) {
        return Err(ApiError::bad_request(format!(
            "Invalid auth_algorithm '{auth}': sha1 was removed in 2026.2; allowed: {:?}",
            ALLOWED_VPN_AUTH_ALGORITHMS
        )));
    }
    if !ALLOWED_VPN_ENC_ALGORITHMS.contains(&enc) {
        return Err(ApiError::bad_request(format!(
            "Invalid encryption_algorithm '{enc}': 3des was removed in 2026.2; allowed: {:?}",
            ALLOWED_VPN_ENC_ALGORITHMS
        )));
    }
    Ok(())
}

/// Mirror `neutron_vpnaas/services/vpn/service_drivers/__init__.py:73-110`:
/// cast `vpnservice_updated` (`{"router": {"id": router_id}}`, v"1.0") to `ipsec_agent.<host>`.
/// Includes OVN SB `Chassis_Private` VPN agents (1:1 with `OVNVPNAgentMonitor`).
async fn notify_vpn_agents_router_updated(st: &SharedState, router_id: &str) {
    let mut hosts = std::collections::BTreeSet::new();
    if let Ok(db) = st.db()
        && let Ok(agents) = db.list_db_agents().await
    {
        for a in agents {
            if a.agent_type.eq_ignore_ascii_case("VPN Agent") && a.admin_state_up && !a.host.is_empty() {
                hosts.insert(a.host);
            }
        }
    }
    if let Ok(ovn_agents) = st.ovn.list_sb_agents().await {
        for a in ovn_agents {
            if a.agent_type.eq_ignore_ascii_case("VPN Agent") && a.admin_state_up && !a.host.is_empty() {
                hosts.insert(a.host);
            }
        }
    }
    for host in hosts {
        let routing_key = format!("ipsec_agent.{host}");
        let args = json!({ "router": { "id": router_id } });
        if let Err(e) = st.rpc.cast(&routing_key, "vpnservice_updated", "1.0", args).await {
            warn!(routing_key = %routing_key, router_id = %router_id, error = %e, "Failed casting vpnservice_updated");
        }
    }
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
    let router_id = req["router_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing router_id"))?;
    let router = st.db()?.get_router(router_id).await?;
    if !auth.is_owner(&router.project_id) {
        return Err(ApiError::forbidden("Not allowed to create VPN service on router owned by another project"));
    }
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    setup_vpn_gateway(&st, pid, router_id).await?;
    let v = st
        .db()?
        .create_vpnservice(
            pid,
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            router_id,
            req["subnet_id"].as_str(),
            req["admin_state_up"].as_bool().unwrap_or(true),
        )
        .await?;
    notify_vpn_agents_router_updated(&st, router_id).await;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "vpnservice": v })),
    ))
}

pub async fn update_vpnservice(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_vpnservice", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_vpnservice(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to update VPN service"));
    }
    let req = body
        .get("vpnservice")
        .ok_or_else(|| ApiError::bad_request("Missing 'vpnservice' body"))?;
    let v = st
        .db()?
        .update_vpnservice(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["admin_state_up"].as_bool(),
        )
        .await?;
    if let Some(rid) = v["router_id"].as_str() {
        notify_vpn_agents_router_updated(&st, rid).await;
    }
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "vpnservice": v }))))
}

pub async fn delete_vpnservice(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_vpnservice", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_vpnservice(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to delete VPN service"));
    }
    let router_id = existing["router_id"].as_str().unwrap_or_default().to_string();
    st.db()?.delete_vpnservice(&id).await?;
    if !router_id.is_empty() {
        notify_vpn_agents_router_updated(&st, &router_id).await;
    }
    if !router_id.is_empty()
        && st.db()?.count_vpnservices_for_router(&router_id).await.unwrap_or(1) == 0
    {
        if let Err(e) = cleanup_vpn_gateway(&st, &router_id).await {
            warn!(router_id = %router_id, error = ?e, "VPN gateway cleanup failed");
        }
    }
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_ikepolicies(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_ikepolicy", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_ikepolicies()
        .await?
        .into_iter()
        .filter(|v| json_owner_matches(&auth, v))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "ikepolicies": filter_json_list(list, &params) })),
    ))
}

pub async fn get_ikepolicy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_ikepolicy", &PolicyTarget::default()).await?;
    let v = st.db()?.get_ikepolicy(&id).await?;
    if !json_owner_matches(&auth, &v) {
        return Err(ApiError::not_found(format!("IKEPolicy {id}")));
    }
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "ikepolicy": v }))))
}

pub async fn create_ikepolicy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_ikepolicy", &PolicyTarget::default()).await?;
    let req = body
        .get("ikepolicy")
        .ok_or_else(|| ApiError::bad_request("Missing 'ikepolicy' body"))?;
    let lifetime_units = req["lifetime"]["units"].as_str().unwrap_or("seconds");
    let lifetime_value = req["lifetime"]["value"].as_i64().unwrap_or(3600) as i32;
    let auth_alg = req["auth_algorithm"].as_str().unwrap_or("sha256");
    let enc_alg = req["encryption_algorithm"].as_str().unwrap_or("aes-128");
    validate_vpn_algorithms(auth_alg, enc_alg)?;
    let v = st
        .db()?
        .create_ikepolicy(
            req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?),
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            auth_alg,
            enc_alg,
            req["phase1_negotiation_mode"].as_str().unwrap_or("main"),
            lifetime_units,
            lifetime_value,
            req["ike_version"].as_str().unwrap_or("v2"),
            req["pfs"].as_str().unwrap_or("group14"),
        )
        .await?;
    Ok((StatusCode::CREATED, standard_headers(), Json(json!({ "ikepolicy": v }))))
}

pub async fn update_ikepolicy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_ikepolicy", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_ikepolicy(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to update IKE policy"));
    }
    if st.db()?.list_ipsec_site_connections().await?.iter().any(|c| c["ikepolicy_id"].as_str() == Some(id.as_str())) {
        return Err(ApiError::conflict(format!("IKEPolicy {id} is in use by one or more IPSec site connections.")));
    }
    let req = body
        .get("ikepolicy")
        .ok_or_else(|| ApiError::bad_request("Missing 'ikepolicy' body"))?;
    let auth_alg_opt = req["auth_algorithm"].as_str();
    let enc_alg_opt = req["encryption_algorithm"].as_str();
    if let Some(a) = auth_alg_opt {
        validate_vpn_algorithms(a, enc_alg_opt.unwrap_or("aes-128"))?;
    } else if let Some(e) = enc_alg_opt {
        validate_vpn_algorithms("sha256", e)?;
    }
    let v = st
        .db()?
        .update_ikepolicy(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            auth_alg_opt,
            enc_alg_opt,
            req["pfs"].as_str(),
        )
        .await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "ikepolicy": v }))))
}

pub async fn delete_ikepolicy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_ikepolicy", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_ikepolicy(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to delete IKE policy"));
    }
    st.db()?.delete_ikepolicy(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_ipsecpolicies(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_ipsecpolicy", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_ipsecpolicies()
        .await?
        .into_iter()
        .filter(|v| json_owner_matches(&auth, v))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "ipsecpolicies": filter_json_list(list, &params) })),
    ))
}

pub async fn get_ipsecpolicy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_ipsecpolicy", &PolicyTarget::default()).await?;
    let v = st.db()?.get_ipsecpolicy(&id).await?;
    if !json_owner_matches(&auth, &v) {
        return Err(ApiError::not_found(format!("IPSecPolicy {id}")));
    }
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "ipsecpolicy": v }))))
}

pub async fn create_ipsecpolicy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_ipsecpolicy", &PolicyTarget::default()).await?;
    let req = body
        .get("ipsecpolicy")
        .ok_or_else(|| ApiError::bad_request("Missing 'ipsecpolicy' body"))?;
    let lifetime_units = req["lifetime"]["units"].as_str().unwrap_or("seconds");
    let lifetime_value = req["lifetime"]["value"].as_i64().unwrap_or(3600) as i32;
    let auth_alg = req["auth_algorithm"].as_str().unwrap_or("sha256");
    let enc_alg = req["encryption_algorithm"].as_str().unwrap_or("aes-128");
    validate_vpn_algorithms(auth_alg, enc_alg)?;
    let v = st
        .db()?
        .create_ipsecpolicy(
            req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?),
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            req["transform_protocol"].as_str().unwrap_or("esp"),
            auth_alg,
            enc_alg,
            req["encapsulation_mode"].as_str().unwrap_or("tunnel"),
            lifetime_units,
            lifetime_value,
            req["pfs"].as_str().unwrap_or("group14"),
        )
        .await?;
    Ok((StatusCode::CREATED, standard_headers(), Json(json!({ "ipsecpolicy": v }))))
}

pub async fn update_ipsecpolicy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_ipsecpolicy", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_ipsecpolicy(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to update IPSec policy"));
    }
    if st.db()?.list_ipsec_site_connections().await?.iter().any(|c| c["ipsecpolicy_id"].as_str() == Some(id.as_str())) {
        return Err(ApiError::conflict(format!("IPSecPolicy {id} is in use by one or more IPSec site connections.")));
    }
    let req = body
        .get("ipsecpolicy")
        .ok_or_else(|| ApiError::bad_request("Missing 'ipsecpolicy' body"))?;
    let auth_alg_opt = req["auth_algorithm"].as_str();
    let enc_alg_opt = req["encryption_algorithm"].as_str();
    if let Some(a) = auth_alg_opt {
        validate_vpn_algorithms(a, enc_alg_opt.unwrap_or("aes-128"))?;
    } else if let Some(e) = enc_alg_opt {
        validate_vpn_algorithms("sha256", e)?;
    }
    let v = st
        .db()?
        .update_ipsecpolicy(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            auth_alg_opt,
            enc_alg_opt,
            req["pfs"].as_str(),
        )
        .await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "ipsecpolicy": v }))))
}

pub async fn delete_ipsecpolicy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_ipsecpolicy", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_ipsecpolicy(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to delete IPSec policy"));
    }
    st.db()?.delete_ipsecpolicy(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_ipsec_site_connections(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_ipsec_site_connection", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_ipsec_site_connections()
        .await?
        .into_iter()
        .filter(|v| json_owner_matches(&auth, v))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "ipsec_site_connections": filter_json_list(list, &params) })),
    ))
}

pub async fn get_ipsec_site_connection(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_ipsec_site_connection", &PolicyTarget::default()).await?;
    let v = st.db()?.get_ipsec_site_connection(&id).await?;
    if !json_owner_matches(&auth, &v) {
        return Err(ApiError::not_found(format!("IPSecSiteConnection {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "ipsec_site_connection": v })),
    ))
}

pub async fn create_ipsec_site_connection(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_ipsec_site_connection", &PolicyTarget::default()).await?;
    let req = body
        .get("ipsec_site_connection")
        .ok_or_else(|| ApiError::bad_request("Missing 'ipsec_site_connection' body"))?;
    let mtu_val = req["mtu"].as_i64().unwrap_or(1500) as i32;
    let peer_addr = req["peer_address"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing peer_address"))?;
    let min_mtu = if peer_addr.contains(':') { 1280 } else { 68 };
    if mtu_val < min_mtu {
        return Err(ApiError::bad_request(format!(
            "Invalid MTU {mtu_val}: must be >= {min_mtu}"
        )));
    }
    if let Some(dpd) = req.get("dpd").and_then(Value::as_object) {
        let interval = dpd.get("interval").and_then(Value::as_i64).unwrap_or(30);
        let timeout = dpd.get("timeout").and_then(Value::as_i64).unwrap_or(120);
        if interval < 1 || timeout <= interval {
            return Err(ApiError::bad_request(format!(
                "Invalid DPD interval/timeout ({interval}/{timeout}): timeout must be greater than interval"
            )));
        }
    }
    let vpnservice_id = req["vpnservice_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing vpnservice_id"))?;
    let ipsecpolicy_id = req["ipsecpolicy_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing ipsecpolicy_id"))?;
    let ikepolicy_id = req["ikepolicy_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing ikepolicy_id"))?;
    let svc = st.db()?.get_vpnservice(vpnservice_id).await?;
    if !json_owner_matches(&auth, &svc) {
        return Err(ApiError::forbidden("Not allowed to reference VPN service owned by another project"));
    }
    let ipsec_pol = st.db()?.get_ipsecpolicy(ipsecpolicy_id).await?;
    if !json_owner_matches(&auth, &ipsec_pol) {
        return Err(ApiError::forbidden("Not allowed to reference IPSec policy owned by another project"));
    }
    let ike_pol = st.db()?.get_ikepolicy(ikepolicy_id).await?;
    if !json_owner_matches(&auth, &ike_pol) {
        return Err(ApiError::forbidden("Not allowed to reference IKE policy owned by another project"));
    }
    if let Some(ep_id) = req["local_ep_group_id"].as_str().filter(|s| !s.is_empty()) {
        let ep = st.db()?.get_vpn_endpoint_group(ep_id).await?;
        if !json_owner_matches(&auth, &ep) {
            return Err(ApiError::forbidden("Not allowed to reference local endpoint group owned by another project"));
        }
    }
    if let Some(ep_id) = req["peer_ep_group_id"].as_str().filter(|s| !s.is_empty()) {
        let ep = st.db()?.get_vpn_endpoint_group(ep_id).await?;
        if !json_owner_matches(&auth, &ep) {
            return Err(ApiError::forbidden("Not allowed to reference peer endpoint group owned by another project"));
        }
    }
    let dpd_obj = req.get("dpd").and_then(Value::as_object);
    let dpd_action = dpd_obj
        .and_then(|d| d.get("action").and_then(Value::as_str))
        .unwrap_or("hold");
    let dpd_interval = dpd_obj
        .and_then(|d| d.get("interval").and_then(Value::as_i64))
        .unwrap_or(30) as i32;
    let dpd_timeout = dpd_obj
        .and_then(|d| d.get("timeout").and_then(Value::as_i64))
        .unwrap_or(120) as i32;
    let local_id = req.get("local_id").and_then(Value::as_str);
    let peer_cidrs: Vec<String> = req
        .get("peer_cidrs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let v = st
        .db()?
        .create_ipsec_site_connection(
            req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?),
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            peer_addr,
            req["peer_id"]
                .as_str()
                .ok_or_else(|| ApiError::bad_request("Missing peer_id"))?,
            req["psk"].as_str().unwrap_or(""),
            vpnservice_id,
            ipsecpolicy_id,
            ikepolicy_id,
            req["local_ep_group_id"].as_str(),
            req["peer_ep_group_id"].as_str(),
            mtu_val,
            req["initiator"].as_str().unwrap_or("bi-directional"),
            req["admin_state_up"].as_bool().unwrap_or(true),
            local_id,
            dpd_action,
            dpd_interval,
            dpd_timeout,
            &peer_cidrs,
        )
        .await?;
    if let Some(svc_id) = v["vpnservice_id"].as_str()
        && let Ok(svc) = st.db()?.get_vpnservice(svc_id).await
        && let Some(rid) = svc["router_id"].as_str()
    {
        sync_vpn_static_routes(&st, rid).await;
        notify_vpn_agents_router_updated(&st, rid).await;
    }
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "ipsec_site_connection": v })),
    ))
}

pub async fn update_ipsec_site_connection(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_ipsec_site_connection", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_ipsec_site_connection(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to update IPSec site connection"));
    }
    let req = body
        .get("ipsec_site_connection")
        .ok_or_else(|| ApiError::bad_request("Missing 'ipsec_site_connection' body"))?;
    let eff_peer = req["peer_address"]
        .as_str()
        .or_else(|| existing["peer_address"].as_str())
        .unwrap_or_default();
    if let Some(mtu_val) = req["mtu"].as_i64() {
        let min_mtu = if eff_peer.contains(':') { 1280 } else { 68 };
        if mtu_val < min_mtu {
            return Err(ApiError::bad_request(format!(
                "Invalid MTU {mtu_val}: must be >= {min_mtu}"
            )));
        }
    }
    if let Some(dpd) = req.get("dpd").and_then(Value::as_object) {
        let interval = dpd
            .get("interval")
            .and_then(Value::as_i64)
            .or_else(|| existing.pointer("/dpd/interval").and_then(Value::as_i64))
            .unwrap_or(30);
        let timeout = dpd
            .get("timeout")
            .and_then(Value::as_i64)
            .or_else(|| existing.pointer("/dpd/timeout").and_then(Value::as_i64))
            .unwrap_or(120);
        if interval < 1 || timeout <= interval {
            return Err(ApiError::bad_request(format!(
                "Invalid DPD interval/timeout ({interval}/{timeout}): timeout must be greater than interval"
            )));
        }
    }
    let v = st.db()?.update_ipsec_site_connection(&id, req).await?;
    if let Some(svc_id) = v["vpnservice_id"].as_str()
        && let Ok(svc) = st.db()?.get_vpnservice(svc_id).await
        && let Some(rid) = svc["router_id"].as_str()
    {
        sync_vpn_static_routes(&st, rid).await;
        notify_vpn_agents_router_updated(&st, rid).await;
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "ipsec_site_connection": v })),
    ))
}

pub async fn delete_ipsec_site_connection(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_ipsec_site_connection", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_ipsec_site_connection(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to delete IPSec site connection"));
    }
    let router_id = if let Some(svc_id) = existing["vpnservice_id"].as_str() {
        st.db()?
            .get_vpnservice(svc_id)
            .await
            .ok()
            .and_then(|s| s["router_id"].as_str().map(String::from))
    } else {
        None
    };
    st.db()?.delete_ipsec_site_connection(&id).await?;
    if let Some(rid) = router_id {
        sync_vpn_static_routes(&st, &rid).await;
        notify_vpn_agents_router_updated(&st, &rid).await;
    }
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_vpn_endpoint_groups(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_endpoint_group", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_vpn_endpoint_groups()
        .await?
        .into_iter()
        .filter(|v| json_owner_matches(&auth, v))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "endpoint_groups": filter_json_list(list, &params) })),
    ))
}

pub async fn get_vpn_endpoint_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_endpoint_group", &PolicyTarget::default()).await?;
    let v = st.db()?.get_vpn_endpoint_group(&id).await?;
    if !json_owner_matches(&auth, &v) {
        return Err(ApiError::not_found(format!("EndpointGroup {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "endpoint_group": v })),
    ))
}

pub async fn create_vpn_endpoint_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_endpoint_group", &PolicyTarget::default()).await?;
    let req = body
        .get("endpoint_group")
        .ok_or_else(|| ApiError::bad_request("Missing 'endpoint_group' body"))?;
    let ep_type = req["type"].as_str().unwrap_or("cidr");
    if !matches!(ep_type, "subnet" | "cidr" | "vlan" | "router" | "network") {
        return Err(ApiError::bad_request(format!(
            "Invalid endpoint group type '{ep_type}'"
        )));
    }
    let eps: Vec<String> = req["endpoints"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    // Exact 1:1 with neutron_vpnaas/db/vpn/vpn_validator.py:328-356
    if eps.is_empty() {
        return Err(ApiError::bad_request(
            "Endpoint group must contain at least one endpoint",
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for ep in &eps {
        if !seen.insert(ep.as_str()) {
            return Err(ApiError::bad_request(format!(
                "Invalid endpoint '{ep}': endpoints have to be unique"
            )));
        }
        if ep_type == "cidr" && ep.parse::<ipnet::IpNet>().is_err() {
            return Err(ApiError::bad_request(format!(
                "Invalid CIDR endpoint '{ep}' in endpoint group"
            )));
        }
        if ep_type == "subnet" && st.db()?.get_subnet(ep).await.is_err() {
            return Err(ApiError::bad_request(format!(
                "Endpoint subnet '{ep}' does not exist"
            )));
        }
    }
    let v = st
        .db()?
        .create_vpn_endpoint_group(
            req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?),
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            ep_type,
            &eps,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "endpoint_group": v })),
    ))
}

pub async fn update_vpn_endpoint_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_endpoint_group", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_vpn_endpoint_group(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to update VPN endpoint group"));
    }
    let req = body
        .get("endpoint_group")
        .ok_or_else(|| ApiError::bad_request("Missing 'endpoint_group' body"))?;
    let v = st
        .db()?
        .update_vpn_endpoint_group(&id, req["name"].as_str(), req["description"].as_str())
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "endpoint_group": v })),
    ))
}

pub async fn delete_vpn_endpoint_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_endpoint_group", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_vpn_endpoint_group(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to delete VPN endpoint group"));
    }
    st.db()?.delete_vpn_endpoint_group(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Advanced Neutron Extensions: Local IPs, NDP Proxies, Logging, Metering, BGP ---

pub async fn list_local_ips(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_local_ip", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_local_ips()
        .await?
        .into_iter()
        .filter(|v| json_owner_matches(&auth, v))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "local_ips": filter_json_list(list, &params) })),
    ))
}

pub async fn get_local_ip(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_local_ip", &PolicyTarget::default()).await?;
    let v = st.db()?.get_local_ip(&id).await?;
    if !json_owner_matches(&auth, &v) {
        return Err(ApiError::not_found(format!("LocalIP {id}")));
    }
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "local_ip": v }))))
}

pub async fn create_local_ip(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_local_ip", &PolicyTarget::default()).await?;
    let req = body
        .get("local_ip")
        .ok_or_else(|| ApiError::bad_request("Missing 'local_ip' body"))?;
    let v = st
        .db()?
        .create_local_ip(
            req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?),
            req["name"].as_str().unwrap_or(""),
            req["network_id"]
                .as_str()
                .ok_or_else(|| ApiError::bad_request("Missing network_id"))?,
            req["local_port_id"].as_str().unwrap_or(""),
            req["local_ip_address"].as_str().unwrap_or(""),
            req["ip_mode"].as_str().unwrap_or("translate"),
        )
        .await?;
    Ok((StatusCode::CREATED, standard_headers(), Json(json!({ "local_ip": v }))))
}

pub async fn update_local_ip(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_local_ip", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_local_ip(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to update Local IP"));
    }
    let req = body
        .get("local_ip")
        .ok_or_else(|| ApiError::bad_request("Missing 'local_ip' body"))?;
    let v = st
        .db()?
        .update_local_ip(&id, req["name"].as_str(), req["description"].as_str())
        .await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "local_ip": v }))))
}

pub async fn delete_local_ip(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_local_ip", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_local_ip(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to delete Local IP"));
    }
    st.db()?.delete_local_ip(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Local IP Port Associations ---

pub async fn list_local_ip_associations(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(local_ip_id): Path<String>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_local_ip", &PolicyTarget::default()).await?;
    let parent = st.db()?.get_local_ip(&local_ip_id).await?;
    if !json_owner_matches(&auth, &parent) {
        return Err(ApiError::not_found(format!("LocalIP {local_ip_id}")));
    }
    let list = st.db()?.list_local_ip_associations(&local_ip_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "port_associations": filter_json_list(list, &params) })),
    ))
}

pub async fn get_local_ip_association(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((local_ip_id, fixed_port_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_local_ip", &PolicyTarget::default()).await?;
    let parent = st.db()?.get_local_ip(&local_ip_id).await?;
    if !json_owner_matches(&auth, &parent) {
        return Err(ApiError::not_found(format!("LocalIP {local_ip_id}")));
    }
    let assoc = st.db()?.get_local_ip_association(&local_ip_id, &fixed_port_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "port_association": assoc })),
    ))
}

pub async fn create_local_ip_association(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(local_ip_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_local_ip_association", &PolicyTarget::default()).await?;
    let parent = st.db()?.get_local_ip(&local_ip_id).await?;
    if !json_owner_matches(&auth, &parent) {
        return Err(ApiError::forbidden("Not allowed to associate port with Local IP"));
    }
    let req = body
        .get("port_association")
        .ok_or_else(|| ApiError::bad_request("Missing 'port_association' body"))?;
    let fixed_port_id = req["fixed_port_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing port_association.fixed_port_id"))?;
    let assoc = st
        .db()?
        .create_local_ip_association(&local_ip_id, fixed_port_id, req["fixed_ip"].as_str())
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "port_association": assoc })),
    ))
}

pub async fn delete_local_ip_association(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((local_ip_id, fixed_port_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_local_ip_association", &PolicyTarget::default()).await?;
    let parent = st.db()?.get_local_ip(&local_ip_id).await?;
    if !json_owner_matches(&auth, &parent) {
        return Err(ApiError::forbidden("Not allowed to disassociate port from Local IP"));
    }
    st.db()?.delete_local_ip_association(&local_ip_id, &fixed_port_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_ndp_proxies(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_ndp_proxy", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_ndp_proxies()
        .await?
        .into_iter()
        .filter(|v| json_owner_matches(&auth, v))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "ndp_proxies": filter_json_list(list, &params) })),
    ))
}

pub async fn get_ndp_proxy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_ndp_proxy", &PolicyTarget::default()).await?;
    let v = st.db()?.get_ndp_proxy(&id).await?;
    if !json_owner_matches(&auth, &v) {
        return Err(ApiError::not_found(format!("NDPProxy {id}")));
    }
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "ndp_proxy": v }))))
}

pub async fn create_ndp_proxy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_ndp_proxy", &PolicyTarget::default()).await?;
    let req = body
        .get("ndp_proxy")
        .ok_or_else(|| ApiError::bad_request("Missing 'ndp_proxy' body"))?;
    let v = st
        .db()?
        .create_ndp_proxy(
            req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?),
            req["name"].as_str().unwrap_or(""),
            req["router_id"]
                .as_str()
                .ok_or_else(|| ApiError::bad_request("Missing router_id"))?,
            req["port_id"]
                .as_str()
                .ok_or_else(|| ApiError::bad_request("Missing port_id"))?,
            req["ip_address"].as_str().unwrap_or(""),
        )
        .await?;
    Ok((StatusCode::CREATED, standard_headers(), Json(json!({ "ndp_proxy": v }))))
}

pub async fn update_ndp_proxy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_ndp_proxy", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_ndp_proxy(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to update NDP proxy"));
    }
    let req = body
        .get("ndp_proxy")
        .ok_or_else(|| ApiError::bad_request("Missing 'ndp_proxy' body"))?;
    let v = st
        .db()?
        .update_ndp_proxy(&id, req["name"].as_str(), req["description"].as_str())
        .await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "ndp_proxy": v }))))
}

pub async fn delete_ndp_proxy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_ndp_proxy", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_ndp_proxy(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to delete NDP proxy"));
    }
    st.db()?.delete_ndp_proxy(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_logs(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_log", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_logs()
        .await?
        .into_iter()
        .filter(|v| json_owner_matches(&auth, v))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "logs": filter_json_list(list, &params) })),
    ))
}

pub async fn get_log(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_log", &PolicyTarget::default()).await?;
    let v = st.db()?.get_log(&id).await?;
    if !json_owner_matches(&auth, &v) {
        return Err(ApiError::not_found(format!("Log {id}")));
    }
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "log": v }))))
}

pub async fn create_log(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_log", &PolicyTarget::default()).await?;
    let req = body
        .get("log")
        .ok_or_else(|| ApiError::bad_request("Missing 'log' body"))?;
    let v = st
        .db()?
        .create_log(
            req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?),
            req["name"].as_str().unwrap_or(""),
            req["resource_type"].as_str().unwrap_or("security_group"),
            req["resource_id"].as_str(),
            req["target_id"].as_str(),
            req["event"].as_str().unwrap_or("ALL"),
            req["enabled"].as_bool().unwrap_or(true),
        )
        .await?;
    Ok((StatusCode::CREATED, standard_headers(), Json(json!({ "log": v }))))
}

pub async fn update_log(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_log", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_log(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to update log"));
    }
    let req = body
        .get("log")
        .ok_or_else(|| ApiError::bad_request("Missing 'log' body"))?;
    let v = st
        .db()?
        .update_log(
            &id,
            req["name"].as_str(),
            req["enabled"].as_bool(),
            req["description"].as_str(),
        )
        .await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "log": v }))))
}

pub async fn delete_log(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_log", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_log(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to delete log"));
    }
    st.db()?.delete_log(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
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
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_metering_label", &PolicyTarget::default()).await?;
    let list = st.db()?.list_metering_labels().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "metering_labels": filter_json_list(list, &params) })),
    ))
}

pub async fn get_metering_label(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_metering_label", &PolicyTarget::default()).await?;
    let v = st.db()?.get_metering_label(&id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "metering_label": v })),
    ))
}

pub async fn create_metering_label(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_metering_label", &PolicyTarget::default()).await?;
    let req = body
        .get("metering_label")
        .ok_or_else(|| ApiError::bad_request("Missing 'metering_label' body"))?;
    let v = st
        .db()?
        .create_metering_label(
            req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?),
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            req["shared"].as_bool().unwrap_or(false),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "metering_label": v })),
    ))
}

pub async fn delete_metering_label(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_metering_label", &PolicyTarget::default()).await?;
    st.db()?.delete_metering_label(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Metering Label Rules ---

pub async fn list_metering_label_rules(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_metering_label_rule", &PolicyTarget::default()).await?;
    let list = st.db()?.list_metering_label_rules().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "metering_label_rules": filter_json_list(list, &params) })),
    ))
}

pub async fn get_metering_label_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_metering_label_rule", &PolicyTarget::default()).await?;
    let v = st.db()?.get_metering_label_rule(&id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "metering_label_rule": v })),
    ))
}

pub async fn create_metering_label_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "create_metering_label_rule", &PolicyTarget::default()).await?;
    let req = body
        .get("metering_label_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'metering_label_rule' body"))?;
    let label_id = req["metering_label_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing metering_label_rule.metering_label_id"))?;
    let remote_ip_prefix = req["remote_ip_prefix"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing metering_label_rule.remote_ip_prefix"))?;
    let direction = req["direction"].as_str().unwrap_or("ingress");
    let excluded = req["excluded"].as_bool().unwrap_or(false);
    let v = st
        .db()?
        .create_metering_label_rule(label_id, direction, remote_ip_prefix, excluded)
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "metering_label_rule": v })),
    ))
}

pub async fn delete_metering_label_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_metering_label_rule", &PolicyTarget::default()).await?;
    st.db()?.delete_metering_label_rule(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_bgp_speakers(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_bgp_speaker", &PolicyTarget::default()).await?;
    let list = st.db()?.list_bgp_speakers().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "bgp_speakers": filter_json_list(list, &params) })),
    ))
}

pub async fn get_bgp_speaker(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_bgp_speaker", &PolicyTarget::default()).await?;
    let v = st.db()?.get_bgp_speaker(&id).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "bgp_speaker": v }))))
}

pub async fn create_bgp_speaker(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_bgp_speaker", &PolicyTarget::default()).await?;
    let req = body
        .get("bgp_speaker")
        .ok_or_else(|| ApiError::bad_request("Missing 'bgp_speaker' body"))?;
    let v = st
        .db()?
        .create_bgp_speaker(
            req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?),
            req["name"].as_str().unwrap_or(""),
            req["local_as"].as_i64().unwrap_or(64512) as i32,
            req["ip_version"].as_i64().unwrap_or(4) as i32,
            req["advertise_floating_ip_host_routes"].as_bool().unwrap_or(true),
            req["advertise_tenant_networks"].as_bool().unwrap_or(true),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "bgp_speaker": v })),
    ))
}

pub async fn update_bgp_speaker(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_bgp_speaker", &PolicyTarget::default()).await?;
    let req = body
        .get("bgp_speaker")
        .ok_or_else(|| ApiError::bad_request("Missing 'bgp_speaker' body"))?;
    let v = st
        .db()?
        .update_bgp_speaker(
            &id,
            req["name"].as_str(),
            req["advertise_floating_ip_host_routes"].as_bool(),
            req["advertise_tenant_networks"].as_bool(),
        )
        .await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "bgp_speaker": v }))))
}

pub async fn delete_bgp_speaker(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_bgp_speaker", &PolicyTarget::default()).await?;
    st.db()?.delete_bgp_speaker(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- BGP Speaker Member Actions ---

pub async fn add_bgp_peer(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "add_bgp_peer", &PolicyTarget::default()).await?;
    let peer_id = body["bgp_peer_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing 'bgp_peer_id'"))?;
    st.db()?.add_bgp_peer_to_speaker(&id, peer_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "bgp_peer_id": peer_id })),
    ))
}

pub async fn remove_bgp_peer(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "remove_bgp_peer", &PolicyTarget::default()).await?;
    let peer_id = body["bgp_peer_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing 'bgp_peer_id'"))?;
    st.db()?.remove_bgp_peer_from_speaker(&id, peer_id).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({}))))
}

pub async fn add_gateway_network(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "add_gateway_network", &PolicyTarget::default()).await?;
    let network_id = body["network_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing 'network_id'"))?;
    st.db()?.add_gateway_network_to_speaker(&id, network_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "network_id": network_id })),
    ))
}

pub async fn remove_gateway_network(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "remove_gateway_network", &PolicyTarget::default()).await?;
    let network_id = body["network_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing 'network_id'"))?;
    st.db()?.remove_gateway_network_from_speaker(&id, network_id).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({}))))
}

pub async fn get_advertised_routes(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_bgp_speaker", &PolicyTarget::default()).await?;
    let routes = st.db()?.get_bgp_speaker_advertised_routes(&id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "advertised_routes": routes })),
    ))
}

pub async fn list_bgp_peers(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_bgp_peer", &PolicyTarget::default()).await?;
    let list = st.db()?.list_bgp_peers().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "bgp_peers": filter_json_list(list, &params) })),
    ))
}

pub async fn get_bgp_peer(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_bgp_peer", &PolicyTarget::default()).await?;
    let v = st.db()?.get_bgp_peer(&id).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "bgp_peer": v }))))
}

pub async fn create_bgp_peer(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_bgp_peer", &PolicyTarget::default()).await?;
    let req = body
        .get("bgp_peer")
        .ok_or_else(|| ApiError::bad_request("Missing 'bgp_peer' body"))?;
    let v = st
        .db()?
        .create_bgp_peer(
            req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?),
            req["name"].as_str().unwrap_or(""),
            req["peer_ip"]
                .as_str()
                .ok_or_else(|| ApiError::bad_request("Missing peer_ip"))?,
            req["remote_as"].as_i64().unwrap_or(64513) as i32,
            req["auth_type"].as_str().unwrap_or("none"),
            req["password"].as_str(),
        )
        .await?;
    Ok((StatusCode::CREATED, standard_headers(), Json(json!({ "bgp_peer": v }))))
}

pub async fn update_bgp_peer(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_bgp_peer", &PolicyTarget::default()).await?;
    let req = body
        .get("bgp_peer")
        .ok_or_else(|| ApiError::bad_request("Missing 'bgp_peer' body"))?;
    let v = st
        .db()?
        .update_bgp_peer(&id, req["name"].as_str(), req["password"].as_str())
        .await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "bgp_peer": v }))))
}

pub async fn delete_bgp_peer(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_bgp_peer", &PolicyTarget::default()).await?;
    st.db()?.delete_bgp_peer(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- FWaaS v2: Firewall Groups, Policies, Rules ---

pub async fn list_firewall_groups(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_firewall_group", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_firewall_groups()
        .await?
        .into_iter()
        .filter(|v| json_owner_matches(&auth, v) || v["shared"].as_bool().unwrap_or(false))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "firewall_groups": filter_json_list(list, &params) })),
    ))
}

pub async fn get_firewall_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_firewall_group", &PolicyTarget::default()).await?;
    let v = st.db()?.get_firewall_group(&id).await?;
    if !json_owner_matches(&auth, &v) && !v["shared"].as_bool().unwrap_or(false) {
        return Err(ApiError::not_found(format!("FirewallGroup {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "firewall_group": v })),
    ))
}

pub async fn create_firewall_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_firewall_group", &PolicyTarget::default()).await?;
    let req = body
        .get("firewall_group")
        .ok_or_else(|| ApiError::bad_request("Missing 'firewall_group' body"))?;
    let v = st
        .db()?
        .create_firewall_group(
            req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?),
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            req["ingress_firewall_policy_id"].as_str(),
            req["egress_firewall_policy_id"].as_str(),
            req["admin_state_up"].as_bool().unwrap_or(true),
            req["shared"].as_bool().unwrap_or(false),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "firewall_group": v })),
    ))
}

pub async fn update_firewall_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_firewall_group", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_firewall_group(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to update firewall group"));
    }
    let req = body
        .get("firewall_group")
        .ok_or_else(|| ApiError::bad_request("Missing 'firewall_group' body"))?;
    let ing = req.get("ingress_firewall_policy_id").map(|v| v.as_str());
    let egr = req.get("egress_firewall_policy_id").map(|v| v.as_str());
    let v = st
        .db()?
        .update_firewall_group(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            ing,
            egr,
            req["admin_state_up"].as_bool(),
            req["shared"].as_bool(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "firewall_group": v })),
    ))
}

pub async fn delete_firewall_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_firewall_group", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_firewall_group(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to delete firewall group"));
    }
    st.db()?.delete_firewall_group(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_firewall_policies(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_firewall_policy", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_firewall_policies()
        .await?
        .into_iter()
        .filter(|v| json_owner_matches(&auth, v) || v["shared"].as_bool().unwrap_or(false))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "firewall_policies": filter_json_list(list, &params) })),
    ))
}

pub async fn get_firewall_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_firewall_policy", &PolicyTarget::default()).await?;
    let v = st.db()?.get_firewall_policy(&id).await?;
    if !json_owner_matches(&auth, &v) && !v["shared"].as_bool().unwrap_or(false) {
        return Err(ApiError::not_found(format!("FirewallPolicy {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "firewall_policy": v })),
    ))
}

pub async fn create_firewall_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_firewall_policy", &PolicyTarget::default()).await?;
    let req = body
        .get("firewall_policy")
        .ok_or_else(|| ApiError::bad_request("Missing 'firewall_policy' body"))?;
    let v = st
        .db()?
        .create_firewall_policy(
            req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?),
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            req["shared"].as_bool().unwrap_or(false),
            req["audited"].as_bool().unwrap_or(false),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "firewall_policy": v })),
    ))
}

pub async fn update_firewall_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_firewall_policy", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_firewall_policy(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to update firewall policy"));
    }
    let req = body
        .get("firewall_policy")
        .ok_or_else(|| ApiError::bad_request("Missing 'firewall_policy' body"))?;
    let v = st
        .db()?
        .update_firewall_policy(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["shared"].as_bool(),
            req["audited"].as_bool(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "firewall_policy": v })),
    ))
}

pub async fn delete_firewall_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_firewall_policy", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_firewall_policy(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to delete firewall policy"));
    }
    st.db()?.delete_firewall_policy(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn insert_firewall_policy_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(
        &st,
        &headers,
        "insert_rule",
        &PolicyTarget::default(),
    )
    .await?;
    let existing = st.db()?.get_firewall_policy(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden(
            "Not allowed to insert rule into firewall policy",
        ));
    }
    let rule_id = body
        .get("firewall_rule_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError::bad_request("Missing 'firewall_rule_id'"))?;
    let insert_before = body.get("insert_before").and_then(Value::as_str);
    let insert_after = body.get("insert_after").and_then(Value::as_str);
    let updated = st
        .db()?
        .insert_firewall_policy_rule(&id, rule_id, insert_before, insert_after)
        .await?;
    Ok((StatusCode::OK, standard_headers(), Json(updated)))
}

pub async fn remove_firewall_policy_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(
        &st,
        &headers,
        "remove_rule",
        &PolicyTarget::default(),
    )
    .await?;
    let existing = st.db()?.get_firewall_policy(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden(
            "Not allowed to remove rule from firewall policy",
        ));
    }
    let rule_id = body
        .get("firewall_rule_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError::bad_request("Missing 'firewall_rule_id'"))?;
    let updated = st.db()?.remove_firewall_policy_rule(&id, rule_id).await?;
    Ok((StatusCode::OK, standard_headers(), Json(updated)))
}

pub async fn list_firewall_rules(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_firewall_rule", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_firewall_rules()
        .await?
        .into_iter()
        .filter(|v| json_owner_matches(&auth, v) || v["shared"].as_bool().unwrap_or(false))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "firewall_rules": filter_json_list(list, &params) })),
    ))
}

pub async fn get_firewall_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_firewall_rule", &PolicyTarget::default()).await?;
    let v = st.db()?.get_firewall_rule(&id).await?;
    if !json_owner_matches(&auth, &v) && !v["shared"].as_bool().unwrap_or(false) {
        return Err(ApiError::not_found(format!("FirewallRule {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "firewall_rule": v })),
    ))
}

pub async fn create_firewall_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_firewall_rule", &PolicyTarget::default()).await?;
    let req = body
        .get("firewall_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'firewall_rule' body"))?;
    let v = st
        .db()?
        .create_firewall_rule(
            req["project_id"].as_str().or_else(|| req["tenant_id"].as_str()).filter(|s| auth.is_admin && !s.is_empty()).unwrap_or(auth.project_id()?),
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            req["protocol"].as_str(),
            req["ip_version"].as_i64().unwrap_or(4) as i32,
            req["source_ip_address"].as_str(),
            req["destination_ip_address"].as_str(),
            req["action"].as_str().unwrap_or("deny"),
            req["enabled"].as_bool().unwrap_or(true),
            req["shared"].as_bool().unwrap_or(false),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "firewall_rule": v })),
    ))
}

pub async fn update_firewall_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_firewall_rule", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_firewall_rule(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to update firewall rule"));
    }
    let req = body
        .get("firewall_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'firewall_rule' body"))?;
    let v = st
        .db()?
        .update_firewall_rule(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["action"].as_str(),
            req["enabled"].as_bool(),
            req["shared"].as_bool(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "firewall_rule": v })),
    ))
}

pub async fn delete_firewall_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_firewall_rule", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_firewall_rule(&id).await?;
    if !json_owner_matches(&auth, &existing) {
        return Err(ApiError::forbidden("Not allowed to delete firewall rule"));
    }
    st.db()?.delete_firewall_rule(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Standard-Attr Tags (for ALL taggable Neutron resources) ---

fn map_resource_to_table(res: &str) -> Result<&'static str, ApiError> {
    match res {
        "networks" => Ok("networks"),
        "subnets" => Ok("subnets"),
        "subnetpools" => Ok("subnetpools"),
        "ports" => Ok("ports"),
        "security-groups" | "security_groups" => Ok("securitygroups"),
        "routers" => Ok("routers"),
        "floatingips" => Ok("floatingips"),
        "policies" => Ok("qos_policies"),
        "trunks" => Ok("trunks"),
        "network-segment-ranges" | "network_segment_ranges" => Ok("network_segment_ranges"),
        "address-groups" | "address_groups" => Ok("address_groups"),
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
