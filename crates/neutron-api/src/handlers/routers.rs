use crate::{
    authz::{authenticate_and_enforce, standard_headers},
    error::ApiError,
    state::SharedState,
    views::{filter_json_list, fip_json, router_json},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use neutron_db::HostRoute;
use neutron_ovn::OvnFloatingIpSpec;
use neutron_policy::PolicyTarget;
use serde_json::{Value, json};

async fn lookup_fip_external_mac(st: &SharedState, fip_id: &str) -> Option<String> {
    let db = st.db().ok()?;
    let ports = db.list_ports().await.ok()?;
    ports
        .into_iter()
        .find(|p| p.device_id == fip_id && p.device_owner == "network:floatingip")
        .map(|p| p.mac_address)
        .filter(|m| !m.is_empty())
}

pub async fn list_routers(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_router", &PolicyTarget::default()).await?;
    let pid = auth.identity.project_id.as_deref();
    let list: Vec<Value> = st
        .db()?
        .list_routers()
        .await?
        .into_iter()
        .filter(|r| auth.is_admin || Some(r.project_id.as_str()) == pid)
        .map(|r| router_json(&r, &st.cfg.default_availability_zones))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "routers": filter_json_list(list, &params) })),
    ))
}

pub async fn get_router(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_router", &PolicyTarget::default()).await?;
    let r = st.db()?.get_router(&id).await?;
    if !auth.is_owner(&r.project_id) {
        return Err(ApiError::not_found(format!("Router {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "router": router_json(&r, &st.cfg.default_availability_zones) })),
    ))
}

pub async fn create_router(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_router", &PolicyTarget::default()).await?;
    let req = body
        .get("router")
        .ok_or_else(|| ApiError::bad_request("Missing 'router' body"))?;
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    let r = st
        .db()?
        .create_router(
            pid,
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            req["admin_state_up"].as_bool().unwrap_or(true),
            req.get("external_gateway_info"),
            req["flavor_id"].as_str(),
        )
        .await?;
    let _ = st.ovn.sync_router_create(&r.id, &r.name).await;
    st.metrics.inc_ovn();
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "router": router_json(&r, &st.cfg.default_availability_zones) })),
    ))
}

pub async fn update_router(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_router", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_router(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update router"));
    }
    let req = body
        .get("router")
        .ok_or_else(|| ApiError::bad_request("Missing 'router' body"))?;
    let routes: Option<Vec<HostRoute>> = req.get("routes").and_then(|v| v.as_array()).map(|arr| {
        arr.iter()
            .filter_map(|x| {
                Some(HostRoute {
                    destination: x["destination"].as_str()?.to_string(),
                    nexthop: x["nexthop"].as_str()?.to_string(),
                })
            })
            .collect()
    });
    let ext_gw = req
        .get("external_gateway_info")
        .map(|v| if v.is_null() { None } else { Some(v) });
    let r = st
        .db()?
        .update_router(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["admin_state_up"].as_bool(),
            routes.as_deref(),
            ext_gw,
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "router": router_json(&r, &st.cfg.default_availability_zones) })),
    ))
}

pub async fn delete_router(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_router", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_router(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete router"));
    }
    st.db()?.delete_router(&id).await?;
    let _ = st.ovn.sync_router_delete(&id).await;
    st.metrics.inc_ovn();
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn add_router_interface(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "add_router_interface", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_router(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify router"));
    }
    let res = st
        .db()?
        .add_router_interface(&id, body["subnet_id"].as_str(), body["port_id"].as_str())
        .await?;
    Ok((StatusCode::OK, standard_headers(), Json(res)))
}

pub async fn remove_router_interface(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "remove_router_interface", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_router(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify router"));
    }
    let res = st
        .db()?
        .remove_router_interface(&id, body["subnet_id"].as_str(), body["port_id"].as_str())
        .await?;
    Ok((StatusCode::OK, standard_headers(), Json(res)))
}

pub async fn add_extraroutes(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_router", &PolicyTarget::default()).await?;
    let cur = st.db()?.get_router(&id).await?;
    if !auth.is_owner(&cur.project_id) {
        return Err(ApiError::forbidden("Not allowed to update router"));
    }
    let mut routes = cur.routes;
    if let Some(arr) = body["router"]["routes"].as_array() {
        for x in arr {
            if let (Some(d), Some(n)) = (x["destination"].as_str(), x["nexthop"].as_str()) {
                if !routes.iter().any(|r| r.destination == d && r.nexthop == n) {
                    routes.push(HostRoute {
                        destination: d.to_string(),
                        nexthop: n.to_string(),
                    });
                }
            }
        }
    }
    let r = st
        .db()?
        .update_router(&id, None, None, None, Some(&routes), None)
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "router": router_json(&r, &st.cfg.default_availability_zones) })),
    ))
}

pub async fn remove_extraroutes(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_router", &PolicyTarget::default()).await?;
    let cur = st.db()?.get_router(&id).await?;
    if !auth.is_owner(&cur.project_id) {
        return Err(ApiError::forbidden("Not allowed to update router"));
    }
    let mut routes = cur.routes;
    if let Some(arr) = body["router"]["routes"].as_array() {
        for x in arr {
            if let (Some(d), Some(n)) = (x["destination"].as_str(), x["nexthop"].as_str()) {
                routes.retain(|r| !(r.destination == d && r.nexthop == n));
            }
        }
    }
    let r = st
        .db()?
        .update_router(&id, None, None, None, Some(&routes), None)
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "router": router_json(&r, &st.cfg.default_availability_zones) })),
    ))
}

pub async fn add_external_gateways(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_router", &PolicyTarget::default()).await?;
    let cur = st.db()?.get_router(&id).await?;
    if !auth.is_owner(&cur.project_id) {
        return Err(ApiError::forbidden("Not allowed to update router"));
    }
    let gw = body["router"]["external_gateways"]
        .as_array()
        .and_then(|a| a.first());
    let r = if let Some(g) = gw {
        st.db()?
            .update_router(&id, None, None, None, None, Some(Some(g)))
            .await?
    } else {
        cur
    };
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "router": router_json(&r, &st.cfg.default_availability_zones) })),
    ))
}

pub async fn update_external_gateways(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_router", &PolicyTarget::default()).await?;
    let cur = st.db()?.get_router(&id).await?;
    if !auth.is_owner(&cur.project_id) {
        return Err(ApiError::forbidden("Not allowed to update router"));
    }
    let gw = body["router"]["external_gateways"]
        .as_array()
        .and_then(|a| a.first());
    let r = if let Some(g) = gw {
        st.db()?
            .update_router(&id, None, None, None, None, Some(Some(g)))
            .await?
    } else {
        cur
    };
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "router": router_json(&r, &st.cfg.default_availability_zones) })),
    ))
}

pub async fn remove_external_gateways(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(_body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_router", &PolicyTarget::default()).await?;
    let cur = st.db()?.get_router(&id).await?;
    if !auth.is_owner(&cur.project_id) {
        return Err(ApiError::forbidden("Not allowed to update router"));
    }
    let r = st
        .db()?
        .update_router(&id, None, None, None, None, Some(None))
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "router": router_json(&r, &st.cfg.default_availability_zones) })),
    ))
}

// --- Floating IPs ---

pub async fn list_floatingips(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_floatingip", &PolicyTarget::default()).await?;
    let pid = auth.identity.project_id.as_deref();
    let list: Vec<Value> = st
        .db()?
        .list_floatingips()
        .await?
        .into_iter()
        .filter(|f| auth.is_admin || Some(f.project_id.as_str()) == pid)
        .map(|f| fip_json(&f))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "floatingips": filter_json_list(list, &params) })),
    ))
}

pub async fn get_floatingip(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_floatingip", &PolicyTarget::default()).await?;
    let f = st.db()?.get_floatingip(&id).await?;
    if !auth.is_owner(&f.project_id) {
        return Err(ApiError::not_found(format!("FloatingIP {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "floatingip": fip_json(&f) })),
    ))
}

pub async fn create_floatingip(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_floatingip", &PolicyTarget::default()).await?;
    let req = body
        .get("floatingip")
        .ok_or_else(|| ApiError::bad_request("Missing 'floatingip' body"))?;
    let net_id = req["floating_network_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing floating_network_id"))?;
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    let f = st
        .db()?
        .create_floatingip(
            pid,
            net_id,
            req["subnet_id"].as_str(),
            req["floating_ip_address"].as_str(),
            req["port_id"].as_str(),
            req["fixed_ip_address"].as_str(),
            req["description"].as_str().unwrap_or(""),
        )
        .await?;
    if let (Some(rid), Some(fip_target), Some(port_id)) = (&f.router_id, &f.fixed_ip_address, &f.fixed_port_id) {
        let external_mac = lookup_fip_external_mac(&st, &f.id).await;
        let _ = st
            .ovn
            .sync_floatingip_associate(&OvnFloatingIpSpec {
                fip_id: f.id.clone(),
                router_id: rid.clone(),
                network_id: f.floating_network_id.clone(),
                floating_ip: f.floating_ip_address.clone(),
                fixed_ip: fip_target.clone(),
                port_id: port_id.clone(),
                external_mac,
                revision_number: f.revision_number,
            })
            .await;
        st.metrics.inc_ovn();
    }
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "floatingip": fip_json(&f) })),
    ))
}

pub async fn update_floatingip(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_floatingip", &PolicyTarget::default()).await?;
    let prev = st.db()?.get_floatingip(&id).await?;
    if !auth.is_owner(&prev.project_id) {
        return Err(ApiError::forbidden("Not allowed to update floating IP"));
    }
    let req = body
        .get("floatingip")
        .ok_or_else(|| ApiError::bad_request("Missing 'floatingip' body"))?;
    let port_opt = req
        .get("port_id")
        .map(|v| if v.is_null() { None } else { v.as_str() });
    let f = st
        .db()?
        .update_floatingip(
            &id,
            port_opt,
            req["fixed_ip_address"].as_str(),
            req["description"].as_str(),
        )
        .await?;
    if let Some(old_rid) = &prev.router_id {
        let _ = st.ovn.sync_floatingip_disassociate(old_rid, &prev.floating_ip_address).await;
    }
    if let (Some(rid), Some(fip_target), Some(port_id)) = (&f.router_id, &f.fixed_ip_address, &f.fixed_port_id) {
        let external_mac = lookup_fip_external_mac(&st, &f.id).await;
        let _ = st
            .ovn
            .sync_floatingip_associate(&OvnFloatingIpSpec {
                fip_id: f.id.clone(),
                router_id: rid.clone(),
                network_id: f.floating_network_id.clone(),
                floating_ip: f.floating_ip_address.clone(),
                fixed_ip: fip_target.clone(),
                port_id: port_id.clone(),
                external_mac,
                revision_number: f.revision_number,
            })
            .await;
    }
    st.metrics.inc_ovn();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "floatingip": fip_json(&f) })),
    ))
}

pub async fn delete_floatingip(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_floatingip", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_floatingip(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete floating IP"));
    }
    let deleted = st.db()?.delete_floatingip(&id).await?;
    if let Some(rid) = &deleted.router_id {
        let _ = st
            .ovn
            .sync_floatingip_disassociate(rid, &deleted.floating_ip_address)
            .await;
        st.metrics.inc_ovn();
    }
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Floating IP Port Forwardings ---

pub async fn list_port_forwardings(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(fip_id): Path<String>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_floatingip", &PolicyTarget::default()).await?;
    let fip = st.db()?.get_floatingip(&fip_id).await?;
    if !auth.is_owner(&fip.project_id) {
        return Err(ApiError::not_found(format!("FloatingIP {fip_id}")));
    }
    let list = st.db()?.list_port_forwardings(&fip_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "port_forwardings": filter_json_list(list, &params) })),
    ))
}

pub async fn get_port_forwarding(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((fip_id, pf_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_floatingip", &PolicyTarget::default()).await?;
    let fip = st.db()?.get_floatingip(&fip_id).await?;
    if !auth.is_owner(&fip.project_id) {
        return Err(ApiError::not_found(format!("FloatingIP {fip_id}")));
    }
    let pf = st.db()?.get_port_forwarding(&fip_id, &pf_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "port_forwarding": pf })),
    ))
}

pub async fn create_port_forwarding(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(fip_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_floatingip_port_forwarding", &PolicyTarget::default()).await?;
    let fip = st.db()?.get_floatingip(&fip_id).await?;
    if !auth.is_owner(&fip.project_id) {
        return Err(ApiError::forbidden("Not allowed to create port forwarding on this floating IP"));
    }
    let req = body
        .get("port_forwarding")
        .ok_or_else(|| ApiError::bad_request("Missing 'port_forwarding' body"))?;
    let pf = st
        .db()?
        .create_port_forwarding(
            &fip_id,
            req["internal_port_id"].as_str().unwrap_or_default(),
            req["protocol"].as_str().unwrap_or("tcp"),
            req["internal_ip_address"].as_str().unwrap_or_default(),
            req["internal_port"].as_i64().unwrap_or(0) as i32,
            req["external_port"].as_i64().unwrap_or(0) as i32,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "port_forwarding": pf })),
    ))
}

pub async fn update_port_forwarding(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((fip_id, pf_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_floatingip_port_forwarding", &PolicyTarget::default()).await?;
    let fip = st.db()?.get_floatingip(&fip_id).await?;
    if !auth.is_owner(&fip.project_id) {
        return Err(ApiError::forbidden("Not allowed to update port forwarding on this floating IP"));
    }
    let req = body
        .get("port_forwarding")
        .ok_or_else(|| ApiError::bad_request("Missing 'port_forwarding' body"))?;
    let pf = st
        .db()?
        .update_port_forwarding(
            &fip_id,
            &pf_id,
            req["internal_port_id"].as_str(),
            req["protocol"].as_str(),
            req["internal_ip_address"].as_str(),
            req["internal_port"].as_i64().map(|v| v as i32),
            req["external_port"].as_i64().map(|v| v as i32),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "port_forwarding": pf })),
    ))
}

pub async fn delete_port_forwarding(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((fip_id, pf_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_floatingip_port_forwarding", &PolicyTarget::default()).await?;
    let fip = st.db()?.get_floatingip(&fip_id).await?;
    if !auth.is_owner(&fip.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete port forwarding on this floating IP"));
    }
    st.db()?.delete_port_forwarding(&fip_id, &pf_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_conntrack_helpers(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(router_id): Path<String>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_router", &PolicyTarget::default()).await?;
    let r = st.db()?.get_router(&router_id).await?;
    if !auth.is_owner(&r.project_id) {
        return Err(ApiError::not_found(format!("Router {router_id}")));
    }
    let list = st.db()?.list_conntrack_helpers(&router_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "conntrack_helpers": filter_json_list(list, &params) })),
    ))
}

pub async fn get_conntrack_helper(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((router_id, ch_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_router", &PolicyTarget::default()).await?;
    let r = st.db()?.get_router(&router_id).await?;
    if !auth.is_owner(&r.project_id) {
        return Err(ApiError::not_found(format!("Router {router_id}")));
    }
    let ch = st.db()?.get_conntrack_helper(&router_id, &ch_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "conntrack_helper": ch })),
    ))
}

pub async fn create_conntrack_helper(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(router_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_conntrack_helper", &PolicyTarget::default()).await?;
    let r = st.db()?.get_router(&router_id).await?;
    if !auth.is_owner(&r.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify router conntrack helpers"));
    }
    let req = body
        .get("conntrack_helper")
        .ok_or_else(|| ApiError::bad_request("Missing 'conntrack_helper' body"))?;
    let ch = st
        .db()?
        .create_conntrack_helper(
            &router_id,
            req["protocol"].as_str().unwrap_or("tcp"),
            req["port"].as_i64().unwrap_or(0) as i32,
            req["helper"].as_str().unwrap_or_default(),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "conntrack_helper": ch })),
    ))
}

pub async fn update_conntrack_helper(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((router_id, ch_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_conntrack_helper", &PolicyTarget::default()).await?;
    let r = st.db()?.get_router(&router_id).await?;
    if !auth.is_owner(&r.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify router conntrack helpers"));
    }
    let req = body
        .get("conntrack_helper")
        .ok_or_else(|| ApiError::bad_request("Missing 'conntrack_helper' body"))?;
    let ch = st
        .db()?
        .update_conntrack_helper(
            &router_id,
            &ch_id,
            req["protocol"].as_str(),
            req["port"].as_i64().map(|v| v as i32),
            req["helper"].as_str(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "conntrack_helper": ch })),
    ))
}

pub async fn delete_conntrack_helper(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((router_id, ch_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_conntrack_helper", &PolicyTarget::default()).await?;
    let r = st.db()?.get_router(&router_id).await?;
    if !auth.is_owner(&r.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete router conntrack helpers"));
    }
    st.db()?.delete_conntrack_helper(&router_id, &ch_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}
