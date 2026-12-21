use crate::{
    authz::{authenticate_and_enforce, standard_headers},
    error::ApiError,
    state::SharedState,
    views::{db_agent_json, filter_json_list, network_json, ovn_agent_json, rbac_json, router_json},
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
    let target = req["target_tenant"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing rbac_policy.target_tenant"))?;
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
    st.db()?.delete_vpnservice(&id).await?;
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
    let v = st
        .db()?
        .create_ikepolicy(
            auth.project_id()?,
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            req["auth_algorithm"].as_str().unwrap_or("sha1"),
            req["encryption_algorithm"].as_str().unwrap_or("aes-128"),
            req["phase1_negotiation_mode"].as_str().unwrap_or("main"),
            lifetime_units,
            lifetime_value,
            req["ike_version"].as_str().unwrap_or("v1"),
            req["pfs"].as_str().unwrap_or("group5"),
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
    let req = body
        .get("ikepolicy")
        .ok_or_else(|| ApiError::bad_request("Missing 'ikepolicy' body"))?;
    let v = st
        .db()?
        .update_ikepolicy(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["auth_algorithm"].as_str(),
            req["encryption_algorithm"].as_str(),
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
    let v = st
        .db()?
        .create_ipsecpolicy(
            auth.project_id()?,
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            req["transform_protocol"].as_str().unwrap_or("esp"),
            req["auth_algorithm"].as_str().unwrap_or("sha1"),
            req["encryption_algorithm"].as_str().unwrap_or("aes-128"),
            req["encapsulation_mode"].as_str().unwrap_or("tunnel"),
            lifetime_units,
            lifetime_value,
            req["pfs"].as_str().unwrap_or("group5"),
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
    let req = body
        .get("ipsecpolicy")
        .ok_or_else(|| ApiError::bad_request("Missing 'ipsecpolicy' body"))?;
    let v = st
        .db()?
        .update_ipsecpolicy(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["auth_algorithm"].as_str(),
            req["encryption_algorithm"].as_str(),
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
    let v = st
        .db()?
        .create_ipsec_site_connection(
            auth.project_id()?,
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            req["peer_address"]
                .as_str()
                .ok_or_else(|| ApiError::bad_request("Missing peer_address"))?,
            req["peer_id"]
                .as_str()
                .ok_or_else(|| ApiError::bad_request("Missing peer_id"))?,
            req["psk"].as_str().unwrap_or(""),
            req["vpnservice_id"]
                .as_str()
                .ok_or_else(|| ApiError::bad_request("Missing vpnservice_id"))?,
            req["ipsecpolicy_id"]
                .as_str()
                .ok_or_else(|| ApiError::bad_request("Missing ipsecpolicy_id"))?,
            req["ikepolicy_id"]
                .as_str()
                .ok_or_else(|| ApiError::bad_request("Missing ikepolicy_id"))?,
            req["local_ep_group_id"].as_str(),
            req["peer_ep_group_id"].as_str(),
            req["mtu"].as_i64().unwrap_or(1500) as i32,
            req["initiator"].as_str().unwrap_or("bi-directional"),
            req["admin_state_up"].as_bool().unwrap_or(true),
        )
        .await?;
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
    let v = st
        .db()?
        .update_ipsec_site_connection(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["mtu"].as_i64().map(|m| m as i32),
            req["admin_state_up"].as_bool(),
        )
        .await?;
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
    st.db()?.delete_ipsec_site_connection(&id).await?;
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
    let eps: Vec<String> = req["endpoints"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let v = st
        .db()?
        .create_vpn_endpoint_group(
            auth.project_id()?,
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            req["type"].as_str().unwrap_or("cidr"),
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
            auth.project_id()?,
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
            auth.project_id()?,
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
            auth.project_id()?,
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
            auth.project_id()?,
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
            auth.project_id()?,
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
            auth.project_id()?,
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
            auth.project_id()?,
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
            auth.project_id()?,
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
            auth.project_id()?,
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
