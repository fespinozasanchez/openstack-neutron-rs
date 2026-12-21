use crate::{
    authz::{authenticate_and_enforce, standard_headers},
    error::ApiError,
    state::SharedState,
    views::{filter_json_list, fmt_ts, subnet_json},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use neutron_db::{AllocationPool, HostRoute};
use neutron_policy::PolicyTarget;
use serde_json::{Value, json};
use std::collections::HashMap;

pub async fn list_subnets(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_subnet", &PolicyTarget::default()).await?;
    let pid = auth.identity.project_id.as_deref();
    let nets = st.db()?.list_networks().await?;
    let visible_nets: std::collections::HashSet<String> = nets
        .into_iter()
        .filter(|n| auth.is_admin || n.shared || n.external || Some(n.project_id.as_str()) == pid)
        .map(|n| n.id)
        .collect();
    let subs: Vec<Value> = st
        .db()?
        .list_subnets()
        .await?
        .into_iter()
        .filter(|s| auth.is_admin || visible_nets.contains(&s.network_id))
        .map(|s| subnet_json(&s))
        .collect();
    let filtered = filter_json_list(subs, &params);
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "subnets": filtered })),
    ))
}

pub async fn get_subnet(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_subnet", &PolicyTarget::default()).await?;
    let s = st.db()?.get_subnet(&id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "subnet": subnet_json(&s) })),
    ))
}

pub async fn create_subnet(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_subnet", &PolicyTarget::default()).await?;
    let req = body
        .get("subnet")
        .ok_or_else(|| ApiError::bad_request("Missing 'subnet' body"))?;
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    let network_id = req["network_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing subnet.network_id"))?;
    let cidr = req["cidr"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing subnet.cidr"))?;
    let name = req["name"].as_str().unwrap_or("");
    let desc = req["description"].as_str().unwrap_or("");
    let ip_version = req["ip_version"].as_i64().unwrap_or(4) as i32;
    let gw = if req.get("gateway_ip").map(|v| v.is_null()).unwrap_or(false) {
        Some("")
    } else {
        req["gateway_ip"].as_str()
    };
    let enable_dhcp = req["enable_dhcp"].as_bool().unwrap_or(true);
    let pools = req["allocation_pools"].as_array().map(|arr| {
        arr.iter()
            .filter_map(|p| {
                Some(AllocationPool {
                    start: p["start"].as_str()?.to_string(),
                    end: p["end"].as_str()?.to_string(),
                })
            })
            .collect()
    });
    let dns: Vec<String> = req["dns_nameservers"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let routes: Vec<HostRoute> = req["host_routes"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|r| {
                    Some(HostRoute {
                        destination: r["destination"].as_str()?.to_string(),
                        nexthop: r["nexthop"].as_str()?.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let s = st
        .db()?
        .create_subnet(
            pid,
            network_id,
            name,
            desc,
            ip_version,
            cidr,
            gw,
            enable_dhcp,
            pools,
            &dns,
            &routes,
            req["subnetpool_id"].as_str(),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "subnet": subnet_json(&s) })),
    ))
}

pub async fn update_subnet(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_subnet", &PolicyTarget::default()).await?;
    let req = body
        .get("subnet")
        .ok_or_else(|| ApiError::bad_request("Missing 'subnet' body"))?;
    let gw = req.get("gateway_ip").map(|v| v.as_str());
    let dns: Option<Vec<String>> = req.get("dns_nameservers").and_then(|v| v.as_array()).map(|arr| {
        arr.iter().filter_map(|x| x.as_str().map(String::from)).collect()
    });
    let routes: Option<Vec<HostRoute>> = req.get("host_routes").and_then(|v| v.as_array()).map(|arr| {
        arr.iter()
            .filter_map(|r| {
                Some(HostRoute {
                    destination: r["destination"].as_str()?.to_string(),
                    nexthop: r["nexthop"].as_str()?.to_string(),
                })
            })
            .collect()
    });
    let s = st
        .db()?
        .update_subnet(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            gw,
            req["enable_dhcp"].as_bool(),
            dns.as_deref(),
            routes.as_deref(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "subnet": subnet_json(&s) })),
    ))
}

pub async fn delete_subnet(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_subnet", &PolicyTarget::default()).await?;
    st.db()?.delete_subnet(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- SubnetPools ---

pub async fn list_subnetpools(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_subnetpool", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_subnetpools()
        .await?
        .into_iter()
        .map(|sp| {
            json!({
                "id": sp.id,
                "name": sp.name,
                "tenant_id": sp.project_id,
                "project_id": sp.project_id,
                "ip_version": sp.ip_version,
                "default_prefixlen": sp.default_prefixlen,
                "min_prefixlen": sp.min_prefixlen,
                "max_prefixlen": sp.max_prefixlen,
                "shared": sp.shared,
                "default_quota": sp.default_quota,
                "address_scope_id": sp.address_scope_id,
                "is_default": sp.is_default,
                "prefixes": sp.prefixes,
                "description": sp.description,
                "tags": sp.tags,
                "revision_number": sp.revision_number,
                "created_at": fmt_ts(sp.created_at),
                "updated_at": fmt_ts(sp.updated_at)
            })
        })
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "subnetpools": filter_json_list(list, &params) })),
    ))
}

pub async fn get_subnetpool(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_subnetpool", &PolicyTarget::default()).await?;
    let sp = st
        .db()?
        .list_subnetpools()
        .await?
        .into_iter()
        .find(|x| x.id == id)
        .ok_or_else(|| ApiError::not_found(format!("SubnetPool {id}")))?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "subnetpool": sp })),
    ))
}

pub async fn create_subnetpool(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_subnetpool", &PolicyTarget::default()).await?;
    let req = body
        .get("subnetpool")
        .ok_or_else(|| ApiError::bad_request("Missing 'subnetpool' body"))?;
    let prefixes: Vec<String> = req["prefixes"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if prefixes.is_empty() {
        return Err(ApiError::bad_request("Missing subnetpool.prefixes"));
    }
    let ip_ver = if prefixes[0].contains(':') { 6 } else { 4 };
    let def_len = req["default_prefixlen"].as_i64().unwrap_or(if ip_ver == 6 { 64 } else { 24 }) as i32;
    let min_len = req["min_prefixlen"].as_i64().unwrap_or(def_len as i64) as i32;
    let max_len = req["max_prefixlen"].as_i64().unwrap_or(if ip_ver == 6 { 128 } else { 32 }) as i32;
    let sp = st
        .db()?
        .create_subnetpool(
            auth.project_id()?,
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            &prefixes,
            ip_ver,
            def_len,
            min_len,
            max_len,
            req["shared"].as_bool().unwrap_or(false),
            req["address_scope_id"].as_str(),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "subnetpool": sp })),
    ))
}

pub async fn delete_subnetpool(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_subnetpool", &PolicyTarget::default()).await?;
    st.db()?.delete_subnetpool(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Address Scopes ---

pub async fn list_address_scopes(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_address_scope", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_address_scopes()
        .await?
        .into_iter()
        .map(|a| {
            json!({
                "id": a.id,
                "name": a.name,
                "tenant_id": a.project_id,
                "project_id": a.project_id,
                "shared": a.shared,
                "ip_version": a.ip_version
            })
        })
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "address_scopes": list })),
    ))
}

pub async fn create_address_scope(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_address_scope", &PolicyTarget::default()).await?;
    let req = body
        .get("address_scope")
        .ok_or_else(|| ApiError::bad_request("Missing 'address_scope' body"))?;
    let a = st
        .db()?
        .create_address_scope(
            auth.project_id()?,
            req["name"].as_str().unwrap_or(""),
            req["ip_version"].as_i64().unwrap_or(4) as i32,
            req["shared"].as_bool().unwrap_or(false),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({
            "address_scope": {
                "id": a.id,
                "name": a.name,
                "tenant_id": a.project_id,
                "project_id": a.project_id,
                "shared": a.shared,
                "ip_version": a.ip_version
            }
        })),
    ))
}

pub async fn delete_address_scope(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_address_scope", &PolicyTarget::default()).await?;
    st.db()?.delete_address_scope(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}
