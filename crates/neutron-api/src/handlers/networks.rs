use crate::{
    authz::{authenticate_and_enforce, standard_headers},
    error::ApiError,
    state::SharedState,
    views::{filter_json_list, network_json},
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

pub async fn list_networks(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_network", &PolicyTarget::default()).await?;
    let pid = auth.identity.project_id.as_deref();
    let nets: Vec<Value> = st
        .db()?
        .list_networks()
        .await?
        .into_iter()
        .filter(|n| auth.is_admin || n.shared || n.external || Some(n.project_id.as_str()) == pid)
        .map(|n| network_json(&n))
        .collect();
    let filtered = filter_json_list(nets, &params);
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "networks": filtered })),
    ))
}

pub async fn get_network(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_network", &PolicyTarget::default()).await?;
    let n = st.db()?.get_network(&id).await?;
    if !auth.is_admin
        && !n.shared
        && !n.external
        && Some(n.project_id.as_str()) != auth.identity.project_id.as_deref()
    {
        return Err(ApiError::not_found(format!("Network {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "network": network_json(&n) })),
    ))
}

pub async fn create_network(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_network", &PolicyTarget::default()).await?;
    let req = body
        .get("network")
        .ok_or_else(|| ApiError::bad_request("Missing 'network' body"))?;
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    let name = req["name"].as_str().unwrap_or("");
    let desc = req["description"].as_str().unwrap_or("");
    let admin_up = req["admin_state_up"].as_bool().unwrap_or(true);
    let shared = req["shared"].as_bool().unwrap_or(false);
    let external = req["router:external"].as_bool().unwrap_or(false);
    let mtu = req["mtu"]
        .as_i64()
        .map(|v| v as i32)
        .unwrap_or(st.cfg.global_physnet_mtu);
    let port_sec = req["port_security_enabled"].as_bool().unwrap_or(true);
    let net_type = req["provider:network_type"]
        .as_str()
        .or_else(|| st.cfg.tenant_network_types.first().map(String::as_str))
        .unwrap_or("geneve");
    let physnet = req["provider:physical_network"].as_str();
    let seg_id = req["provider:segmentation_id"].as_i64().map(|v| v as i32);
    let dns_domain = req["dns_domain"].as_str();
    let qos_id = req["qos_policy_id"].as_str();

    let n = st
        .db()?
        .create_network(
            pid,
            name,
            desc,
            admin_up,
            shared,
            external,
            mtu,
            port_sec,
            net_type,
            physnet,
            seg_id,
            dns_domain,
            qos_id,
        )
        .await?;
    let seg = n.segments.first();
    let _ = st
        .ovn
        .sync_network_create(
            &n.id,
            &n.name,
            seg.map(|s| s.network_type.as_str()),
            seg.and_then(|s| s.physical_network.as_deref()),
            seg.and_then(|s| s.segmentation_id),
        )
        .await;
    st.metrics.inc_ovn();

    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "network": network_json(&n) })),
    ))
}

pub async fn update_network(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_network", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_network(&id).await?;
    if !auth.is_admin && Some(existing.project_id.as_str()) != auth.identity.project_id.as_deref() {
        return Err(ApiError::forbidden("Not allowed to update network"));
    }
    let req = body
        .get("network")
        .ok_or_else(|| ApiError::bad_request("Missing 'network' body"))?;
    let n = st
        .db()?
        .update_network(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["admin_state_up"].as_bool(),
            req["shared"].as_bool(),
            req["router:external"].as_bool(),
            req["mtu"].as_i64().map(|v| v as i32),
            req["port_security_enabled"].as_bool(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "network": network_json(&n) })),
    ))
}

pub async fn delete_network(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_network", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_network(&id).await?;
    if !auth.is_admin && Some(existing.project_id.as_str()) != auth.identity.project_id.as_deref() {
        return Err(ApiError::forbidden("Not allowed to delete network"));
    }
    st.db()?.delete_network(&id).await?;
    let _ = st.ovn.sync_network_delete(&id).await;
    st.metrics.inc_ovn();
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_segments(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_segment", &PolicyTarget::default()).await?;
    let segs = st.db()?.list_segments().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "segments": segs })),
    ))
}

pub async fn list_network_ip_availabilities(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_network_ip_availability", &PolicyTarget::default()).await?;
    let list = st.db()?.network_ip_availabilities().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "network_ip_availabilities": list })),
    ))
}

pub async fn get_network_ip_availability(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_network_ip_availability", &PolicyTarget::default()).await?;
    let item = st
        .db()?
        .network_ip_availabilities()
        .await?
        .into_iter()
        .find(|x| x["network_id"].as_str() == Some(&id))
        .ok_or_else(|| ApiError::not_found(format!("Network {id}")))?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "network_ip_availability": item })),
    ))
}

pub async fn list_availability_zones(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_availability_zone", &PolicyTarget::default()).await?;
    let mut azs = Vec::new();
    for az in &st.cfg.default_availability_zones {
        for res in ["network", "router"] {
            azs.push(json!({
                "name": az,
                "resource": res,
                "state": "available"
            }));
        }
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "availability_zones": azs })),
    ))
}

pub async fn list_network_segment_ranges(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_network_segment_range", &PolicyTarget::default()).await?;
    let list = st.db()?.list_network_segment_ranges().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "network_segment_ranges": list })),
    ))
}

pub async fn list_floatingip_pools(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_network", &PolicyTarget::default()).await?;
    let nets = st.db()?.list_networks().await?;
    let subs = st.db()?.list_subnets().await?;
    let mut pools = Vec::new();
    for n in nets.into_iter().filter(|x| x.external) {
        for s in subs.iter().filter(|x| x.network_id == n.id) {
            pools.push(json!({
                "subnet_id": s.id,
                "subnet_name": s.name,
                "tenant_id": n.project_id,
                "project_id": n.project_id,
                "network_id": n.id,
                "cidr": s.cidr
            }));
        }
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "floatingip_pools": pools })),
    ))
}
