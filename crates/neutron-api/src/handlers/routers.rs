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
use neutron_db::{HostRoute, RouterRecord};
use neutron_ovn::{
    OvnDefaultRouteSpec, OvnFloatingIpSpec, OvnRouterGatewaySpec, OvnRouterInterfaceSpec,
    OvnStaticRouteSpec,
};
use neutron_policy::PolicyTarget;
use serde_json::{Value, json};
use tracing::error;

async fn lookup_fip_external_mac(st: &SharedState, fip_id: &str) -> Option<String> {
    let db = st.db().ok()?;
    let ports = db.list_ports().await.ok()?;
    ports
        .into_iter()
        .find(|p| p.device_id == fip_id && p.device_owner == "network:floatingip")
        .map(|p| p.mac_address)
        .filter(|m| !m.is_empty())
}

pub(crate) fn routes_to_ovn_specs(routes: &[HostRoute]) -> Vec<OvnStaticRouteSpec> {
    routes
        .iter()
        .map(|r| OvnStaticRouteSpec {
            destination: r.destination.clone(),
            nexthop: r.nexthop.clone(),
        })
        .collect()
}

async fn build_port_networks(st: &SharedState, fixed_ips: &[neutron_db::FixedIp]) -> Vec<String> {
    let Ok(db) = st.db() else {
        return Vec::new();
    };
    let Ok(subnets) = db.list_subnets().await else {
        return Vec::new();
    };
    let mut nets = Vec::with_capacity(fixed_ips.len());
    for fip in fixed_ips {
        if let Some(sub) = subnets.iter().find(|s| s.id == fip.subnet_id) {
            if let Some(prefix) = sub.cidr.split('/').nth(1) {
                nets.push(format!("{}/{}", fip.ip_address, prefix));
                continue;
            }
        }
        nets.push(fip.ip_address.clone());
    }
    nets
}

pub(crate) async fn build_router_interface_spec(
    st: &SharedState,
    router_id: &str,
    port_id: &str,
) -> Option<OvnRouterInterfaceSpec> {
    let db = st.db().ok()?;
    let port = db.get_port(port_id).await.ok()?;
    let networks = build_port_networks(st, &port.fixed_ips).await;
    Some(OvnRouterInterfaceSpec {
        router_id: router_id.to_string(),
        port_id: port.id,
        network_id: port.network_id,
        mac_address: port.mac_address,
        networks,
        revision_number: port.revision_number,
    })
}

async fn build_router_gateway_spec(
    st: &SharedState,
    router: &RouterRecord,
) -> Option<OvnRouterGatewaySpec> {
    let gw_port_id = router.gw_port_id.as_deref()?;
    let db = st.db().ok()?;
    let gw_port = db.get_port(gw_port_id).await.ok()?;
    let subnets = db.list_subnets().await.unwrap_or_default();
    let ports = db.list_ports().await.unwrap_or_default();
    let networks_list = db.list_networks().await.unwrap_or_default();
    let networks = build_port_networks(st, &gw_port.fixed_ips).await;
    let subnet_ids: Vec<String> = gw_port.fixed_ips.iter().map(|f| f.subnet_id.clone()).collect();
    let external_ip = gw_port
        .fixed_ips
        .iter()
        .find(|f| !f.ip_address.contains(':'))
        .or_else(|| gw_port.fixed_ips.first())
        .map(|f| f.ip_address.clone());
    let enable_snat = router
        .external_gateway_info
        .as_ref()
        .and_then(|g| g["enable_snat"].as_bool())
        .unwrap_or(true);
    let mut snat_cidrs = Vec::new();
    let mut connected_net_ids = vec![gw_port.network_id.clone()];
    for p in ports
        .iter()
        .filter(|p| p.device_id == router.id && p.device_owner == "network:router_interface")
    {
        if !connected_net_ids.contains(&p.network_id) {
            connected_net_ids.push(p.network_id.clone());
        }
        for fip in &p.fixed_ips {
            if let Some(sub) = subnets.iter().find(|s| s.id == fip.subnet_id) {
                if sub.ip_version == 4 && !snat_cidrs.contains(&sub.cidr) {
                    snat_cidrs.push(sub.cidr.clone());
                }
            }
        }
    }
    let gateway_mtu = connected_net_ids
        .iter()
        .filter_map(|nid| networks_list.iter().find(|n| &n.id == nid))
        .map(|n| {
            if n.mtu > 0 {
                n.mtu
            } else {
                match n.segments.first().map(|s| s.network_type.as_str()) {
                    Some("vlan") | Some("flat") => 1500,
                    _ => 1442,
                }
            }
        })
        .min();
    let gw_net_is_provider = networks_list
        .iter()
        .find(|n| n.id == gw_port.network_id)
        .and_then(|n| n.segments.first())
        .map(|s| matches!(s.network_type.as_str(), "vlan" | "flat"))
        .unwrap_or(false);
    let has_overlay_tenant_net = connected_net_ids
        .iter()
        .filter(|nid| *nid != &gw_port.network_id)
        .filter_map(|nid| networks_list.iter().find(|n| n.id == *nid))
        .any(|n| {
            n.segments
                .first()
                .map(|s| !matches!(s.network_type.as_str(), "vlan" | "flat"))
                .unwrap_or(true)
        });
    let reside_on_redirect_chassis = gw_net_is_provider && has_overlay_tenant_net;

    let mut default_routes = Vec::new();
    for fip in &gw_port.fixed_ips {
        if let Some(sub) = subnets.iter().find(|s| s.id == fip.subnet_id) {
            if let Some(gw_ip) = sub.gateway_ip.as_deref().filter(|s| !s.trim().is_empty()) {
                let ip_prefix = if sub.ip_version == 6 { "::/0" } else { "0.0.0.0/0" };
                default_routes.push(OvnDefaultRouteSpec {
                    ip_prefix: ip_prefix.to_string(),
                    nexthop: gw_ip.to_string(),
                    subnet_id: sub.id.clone(),
                });
            }
        }
    }

    Some(OvnRouterGatewaySpec {
        router_id: router.id.clone(),
        port_id: gw_port.id,
        network_id: gw_port.network_id,
        mac_address: gw_port.mac_address,
        networks,
        subnet_ids,
        external_ip,
        snat_cidrs,
        enable_snat,
        gateway_chassis_names: Vec::new(),
        gateway_mtu,
        reside_on_redirect_chassis,
        default_routes,
        revision_number: router.revision_number,
    })
}

async fn sync_router_gw_change(
    st: &SharedState,
    old_router: &RouterRecord,
    new_router: &RouterRecord,
) -> Result<(), ApiError> {
    if !st.ml2.is_ovn_enabled() {
        return Ok(());
    }
    let old_gw_net = old_router
        .external_gateway_info
        .as_ref()
        .and_then(|g| g["network_id"].as_str());
    if let Some(old_net_id) = old_gw_net {
        crate::handlers::qos_trunk::sync_router_gw_qos_to_ovn(st, old_router, Some(old_net_id))
            .await?;
    }
    if let Err(e) = st
        .ovn
        .sync_router_gateway_clear(
            &old_router.id,
            old_router.gw_port_id.as_deref(),
            old_gw_net,
        )
        .await
    {
        error!(router_id = %old_router.id, error = %e, "OVN sync_router_gateway_clear failed");
        return Err(ApiError::from(e));
    }
    if let Some(spec) = build_router_gateway_spec(st, new_router).await {
        if let Err(e) = st.ovn.sync_router_gateway_set(&spec).await {
            error!(router_id = %new_router.id, error = %e, "OVN sync_router_gateway_set failed");
            return Err(ApiError::from(e));
        }
        crate::handlers::qos_trunk::sync_router_gw_qos_to_ovn(st, new_router, None).await?;
    }
    st.metrics.inc_ovn();
    Ok(())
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
    if let Some(gw_net_id) = req
        .get("external_gateway_info")
        .and_then(|g| g.get("network_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let gw_net = st.db()?.get_network(gw_net_id).await?;
        if !gw_net.external {
            return Err(ApiError::bad_request(format!(
                "Bad router request: Network {gw_net_id} is not an external network."
            )));
        }
    }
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
    if st.ml2.is_ovn_enabled() {
        if let Err(e) = st.ovn.sync_router_create(&r.id, &r.name).await {
            error!(router_id = %r.id, error = %e, "OVN sync_router_create failed; rolling back DB record");
            if let Err(rb_err) = st.db()?.delete_router(&r.id).await {
                error!(router_id = %r.id, error = %rb_err, "Rollback delete_router failed");
            }
            return Err(ApiError::from(e));
        }
        if let Some(spec) = build_router_gateway_spec(&st, &r).await {
            if let Err(e) = st.ovn.sync_router_gateway_set(&spec).await {
                error!(router_id = %r.id, error = %e, "OVN sync_router_gateway_set failed; rolling back router");
                let _ = st.ovn.sync_router_delete(&r.id).await;
                let _ = st.db()?.delete_router(&r.id).await;
                return Err(ApiError::from(e));
            }
            if let Err(e) = crate::handlers::qos_trunk::sync_router_gw_qos_to_ovn(&st, &r, None).await {
                error!(router_id = %r.id, error = ?e, "OVN sync_router_gw_qos failed; rolling back router");
                let _ = st.ovn.sync_router_delete(&r.id).await;
                let _ = st.db()?.delete_router(&r.id).await;
                return Err(e);
            }
        }
        st.metrics.inc_ovn();
    }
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
    if let Some(Some(gw_obj)) = ext_gw
        && let Some(gw_net_id) = gw_obj.get("network_id").and_then(Value::as_str).filter(|s| !s.is_empty())
    {
        let gw_net = st.db()?.get_network(gw_net_id).await?;
        if !gw_net.external {
            return Err(ApiError::bad_request(format!(
                "Bad router request: Network {gw_net_id} is not an external network."
            )));
        }
    }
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
    if ext_gw.is_some() {
        sync_router_gw_change(&st, &existing, &r).await?;
    }
    if routes.is_some() && st.ml2.is_ovn_enabled() {
        let specs = routes_to_ovn_specs(&r.routes);
        if let Err(e) = st.ovn.sync_router_static_routes(&id, &specs).await {
            error!(router_id = %id, error = %e, "OVN sync_router_static_routes failed");
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }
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
    if st.ml2.is_ovn_enabled() {
        if let Some(old_gw_net) = existing
            .external_gateway_info
            .as_ref()
            .and_then(|g| g["network_id"].as_str())
        {
            crate::handlers::qos_trunk::sync_router_gw_qos_to_ovn(&st, &existing, Some(old_gw_net))
                .await?;
        }
        if let Err(e) = st.ovn.sync_router_delete(&id).await {
            error!(router_id = %id, error = %e, "OVN sync_router_delete failed");
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }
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
    let sub_req = body["subnet_id"].as_str().filter(|s| !s.is_empty());
    let port_req = body["port_id"].as_str().filter(|s| !s.is_empty());
    // 1:1 with `neutron/db/l3_db.py`: exactly one of subnet_id or port_id must be specified.
    if sub_req.is_some() == port_req.is_some() {
        return Err(ApiError::bad_request(
            "Bad router request: Exactly one of 'subnet_id' or 'port_id' must be specified.",
        ));
    }
    let res = st
        .db()?
        .add_router_interface(&id, sub_req, port_req)
        .await?;
    if st.ml2.is_ovn_enabled() {
        if let Some(pid) = res["port_id"].as_str() {
            if let Some(spec) = build_router_interface_spec(&st, &id, pid).await {
                if let Err(e) = st.ovn.sync_router_interface_add(&spec).await {
                    error!(router_id = %id, port_id = %pid, error = %e, "OVN sync_router_interface_add failed");
                    return Err(ApiError::from(e));
                }
                st.metrics.inc_ovn();
            }
        }
        let enable_snat = existing
            .external_gateway_info
            .as_ref()
            .and_then(|g| g["enable_snat"].as_bool())
            .unwrap_or(true);
        if enable_snat && let Some(ext_ip) = existing
            .external_gateway_info
            .as_ref()
            .and_then(|g| g["external_fixed_ips"].as_array())
            .and_then(|arr| {
                arr.iter()
                    .filter_map(|x| x["ip_address"].as_str())
                    .find(|ip| !ip.contains(':'))
            })
            && let Some(sub_ids) = res["subnet_ids"].as_array()
            && let Ok(db) = st.db()
        {
            for sid in sub_ids.iter().filter_map(Value::as_str) {
                if let Ok(sub) = db.get_subnet(sid).await && sub.ip_version == 4 {
                    if let Err(e) = st.ovn.sync_router_snat_add(&id, ext_ip, &sub.cidr).await {
                        error!(router_id = %id, cidr = %sub.cidr, error = %e, "OVN sync_router_snat_add failed");
                    }
                }
            }
        }
        if let Some(spec) = build_router_gateway_spec(&st, &existing).await {
            if let Err(e) = st
                .ovn
                .sync_router_gateway_options(
                    &spec.port_id,
                    spec.gateway_mtu,
                    spec.reside_on_redirect_chassis,
                )
                .await
            {
                error!(router_id = %id, gw_port_id = %spec.port_id, error = %e, "OVN sync_router_gateway_options failed");
            }
        }
    }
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
    let mut res = st
        .db()?
        .remove_router_interface(&id, body["subnet_id"].as_str(), body["port_id"].as_str())
        .await?;
    let port_deleted = res
        .as_object_mut()
        .and_then(|o| o.remove("port_deleted"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    if st.ml2.is_ovn_enabled() {
        if port_deleted {
            if let (Some(pid), Some(nid)) = (res["port_id"].as_str(), res["network_id"].as_str()) {
                if let Err(e) = st.ovn.sync_router_interface_remove(&id, pid, nid).await {
                    error!(router_id = %id, port_id = %pid, error = %e, "OVN sync_router_interface_remove failed");
                    return Err(ApiError::from(e));
                }
                st.metrics.inc_ovn();
            }
        } else if let Some(pid) = res["port_id"].as_str()
            && let Some(spec) = build_router_interface_spec(&st, &id, pid).await
        {
            if let Err(e) = st.ovn.sync_router_interface_add(&spec).await {
                error!(router_id = %id, port_id = %pid, error = %e, "OVN sync_router_interface_add failed during multi-subnet removal");
                return Err(ApiError::from(e));
            }
            st.metrics.inc_ovn();
        }
        if let Some(sub_ids) = res["subnet_ids"].as_array()
            && let Ok(db) = st.db()
        {
            for sid in sub_ids.iter().filter_map(Value::as_str) {
                if let Ok(sub) = db.get_subnet(sid).await && sub.ip_version == 4 {
                    if let Err(e) = st.ovn.sync_router_snat_remove(&id, &sub.cidr).await {
                        error!(router_id = %id, cidr = %sub.cidr, error = %e, "OVN sync_router_snat_remove failed");
                    }
                }
            }
        }
        if let Some(spec) = build_router_gateway_spec(&st, &existing).await {
            if let Err(e) = st
                .ovn
                .sync_router_gateway_options(
                    &spec.port_id,
                    spec.gateway_mtu,
                    spec.reside_on_redirect_chassis,
                )
                .await
            {
                error!(router_id = %id, gw_port_id = %spec.port_id, error = %e, "OVN sync_router_gateway_options failed");
            }
        }
    }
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
    let specs = routes_to_ovn_specs(&r.routes);
    if st.ml2.is_ovn_enabled() {
        if let Err(e) = st.ovn.sync_router_static_routes(&id, &specs).await {
            error!(router_id = %id, error = %e, "OVN sync_router_static_routes failed on add_extraroutes");
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }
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
    let specs = routes_to_ovn_specs(&r.routes);
    if st.ml2.is_ovn_enabled() {
        if let Err(e) = st.ovn.sync_router_static_routes(&id, &specs).await {
            error!(router_id = %id, error = %e, "OVN sync_router_static_routes failed on remove_extraroutes");
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }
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
        let updated = st
            .db()?
            .update_router(&id, None, None, None, None, Some(Some(g)))
            .await?;
        sync_router_gw_change(&st, &cur, &updated).await?;
        updated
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
        let updated = st
            .db()?
            .update_router(&id, None, None, None, None, Some(Some(g)))
            .await?;
        sync_router_gw_change(&st, &cur, &updated).await?;
        updated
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
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_router", &PolicyTarget::default()).await?;
    let cur = st.db()?.get_router(&id).await?;
    if !auth.is_owner(&cur.project_id) {
        return Err(ApiError::forbidden("Not allowed to update router"));
    }
    // Match upstream neutron/db/l3_extra_gws_db.py:510-524:
    // if `router.external_gateways` is absent or does not match the current gateway,
    // leave the router untouched instead of unconditionally wiping its gateway.
    let Some(gateways) = body
        .get("router")
        .and_then(|r| r.get("external_gateways"))
        .and_then(Value::as_array)
    else {
        return Ok((
            StatusCode::OK,
            standard_headers(),
            Json(json!({ "router": router_json(&cur, &st.cfg.default_availability_zones) })),
        ));
    };
    let current_net_id = cur
        .external_gateway_info
        .as_ref()
        .and_then(|g| g.get("network_id"))
        .and_then(Value::as_str);
    let matches_current = current_net_id.is_some_and(|cur_nid| {
        gateways
            .iter()
            .any(|g| g.get("network_id").and_then(Value::as_str) == Some(cur_nid))
    });
    let r = if matches_current {
        let updated = st
            .db()?
            .update_router(&id, None, None, None, None, Some(None))
            .await?;
        sync_router_gw_change(&st, &cur, &updated).await?;
        updated
    } else {
        cur
    };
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

/// 1:1 with `neutron/db/l3_db.py:1365-1415:_internal_fip_assoc_data` & `_check_and_get_fip_assoc`.
fn validate_fip_assoc_data(
    fip_project_id: &str,
    internal_port: &neutron_db::PortRecord,
    fixed_ip_address: Option<&str>,
    is_admin: bool,
) -> Result<String, ApiError> {
    if internal_port.project_id != fip_project_id && !is_admin {
        return Err(ApiError::bad_request(format!(
            "Cannot process floating IP association with Port {}, since that port is owned by a different project",
            internal_port.id
        )));
    }
    if let Some(target_ip) = fixed_ip_address {
        let parsed: std::net::IpAddr = target_ip.parse().map_err(|_| {
            ApiError::bad_request(format!("Invalid fixed_ip_address '{target_ip}'"))
        })?;
        if !parsed.is_ipv4() {
            return Err(ApiError::bad_request(format!(
                "Cannot process floating IP association with {target_ip}, since that is not an IPv4 address"
            )));
        }
        if !internal_port
            .fixed_ips
            .iter()
            .any(|f| f.ip_address == target_ip)
        {
            return Err(ApiError::bad_request(format!(
                "Port {} does not have fixed ip {target_ip}",
                internal_port.id
            )));
        }
        Ok(target_ip.to_owned())
    } else {
        let ipv4s: Vec<&str> = internal_port
            .fixed_ips
            .iter()
            .map(|f| f.ip_address.as_str())
            .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
            .collect();
        match ipv4s.len() {
            0 => Err(ApiError::bad_request(format!(
                "Cannot add floating IP to port {} that has no fixed IPv4 addresses",
                internal_port.id
            ))),
            1 => Ok(ipv4s[0].to_owned()),
            _ => Err(ApiError::bad_request(format!(
                "Port {} has multiple fixed IPv4 addresses. Must provide a specific IPv4 address when assigning a floating IP",
                internal_port.id
            ))),
        }
    }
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
    let ext_net = st.db()?.get_network(net_id).await?;
    if !ext_net.external {
        return Err(ApiError::bad_request(format!(
            "Network {net_id} is not a valid external network."
        )));
    }
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    let port_id_req = req["port_id"].as_str().filter(|s| !s.is_empty());
    let fixed_ip_req = req["fixed_ip_address"].as_str().filter(|s| !s.is_empty());
    if fixed_ip_req.is_some() && port_id_req.is_none() {
        return Err(ApiError::bad_request(
            "fixed_ip_address cannot be specified without a port_id",
        ));
    }
    let validated_fixed_ip = if let Some(port_id) = port_id_req {
        let port = st.db()?.get_port(port_id).await?;
        Some(validate_fip_assoc_data(pid, &port, fixed_ip_req, auth.is_admin)?)
    } else {
        None
    };
    let mut f = st
        .db()?
        .create_floatingip(
            pid,
            net_id,
            req["subnet_id"].as_str(),
            req["floating_ip_address"].as_str(),
            port_id_req,
            validated_fixed_ip.as_deref(),
            req["description"].as_str().unwrap_or(""),
        )
        .await?;
    if let Some(qos_val) = req.get("qos_policy_id") {
        let qos_opt = if qos_val.is_null() {
            None
        } else {
            qos_val.as_str()
        };
        st.db()?.set_floatingip_qos_policy(&f.id, qos_opt).await?;
        f = st.db()?.get_floatingip(&f.id).await?;
    }
    if st.ml2.is_ovn_enabled() {
        if let (Some(rid), Some(fip_target), Some(port_id)) = (&f.router_id, &f.fixed_ip_address, &f.fixed_port_id) {
            let external_mac = lookup_fip_external_mac(&st, &f.id).await;
            if let Err(e) = st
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
                .await
            {
                error!(fip_id = %f.id, router_id = %rid, error = %e, "OVN sync_floatingip_associate failed; rolling back FIP");
                let _ = st.db()?.delete_floatingip(&f.id).await;
                return Err(ApiError::from(e));
            }
            if let Err(e) = crate::handlers::qos_trunk::sync_fip_qos_to_ovn(&st, &f, false).await {
                error!(fip_id = %f.id, error = ?e, "OVN sync_fip_qos failed; rolling back FIP");
                let _ = st.ovn.sync_floatingip_disassociate(rid, &f.floating_ip_address).await;
                let _ = st.db()?.delete_floatingip(&f.id).await;
                return Err(e);
            }
            st.metrics.inc_ovn();
        }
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
    let fixed_ip_req = req["fixed_ip_address"].as_str().filter(|s| !s.is_empty());
    let validated_fixed_ip = match port_opt {
        Some(Some(port_id)) => {
            let port = st.db()?.get_port(port_id).await?;
            Some(validate_fip_assoc_data(&prev.project_id, &port, fixed_ip_req, auth.is_admin)?)
        }
        Some(None) | None => {
            if fixed_ip_req.is_some() {
                return Err(ApiError::bad_request(
                    "fixed_ip_address cannot be specified without a port_id",
                ));
            }
            None
        }
    };
    let mut f = st
        .db()?
        .update_floatingip(
            &id,
            port_opt,
            validated_fixed_ip.as_deref(),
            req["description"].as_str(),
        )
        .await?;
    if let Some(qos_val) = req.get("qos_policy_id") {
        let qos_opt = if qos_val.is_null() {
            None
        } else {
            qos_val.as_str()
        };
        st.db()?.set_floatingip_qos_policy(&id, qos_opt).await?;
        f = st.db()?.get_floatingip(&id).await?;
    }
    if st.ml2.is_ovn_enabled() {
        if let Some(old_rid) = &prev.router_id {
            if let Err(e) = st
                .ovn
                .sync_floatingip_disassociate(old_rid, &prev.floating_ip_address)
                .await
            {
                error!(fip_id = %id, router_id = %old_rid, error = %e, "OVN sync_floatingip_disassociate failed on update");
                return Err(ApiError::from(e));
            }
        }
        if let (Some(rid), Some(fip_target), Some(port_id)) = (&f.router_id, &f.fixed_ip_address, &f.fixed_port_id) {
            let external_mac = lookup_fip_external_mac(&st, &f.id).await;
            if let Err(e) = st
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
                .await
            {
                error!(fip_id = %f.id, router_id = %rid, error = %e, "OVN sync_floatingip_associate failed on update");
                return Err(ApiError::from(e));
            }
        }
        crate::handlers::qos_trunk::sync_fip_qos_to_ovn(&st, &f, false).await?;
        st.metrics.inc_ovn();
    }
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
    if st.ml2.is_ovn_enabled() {
        crate::handlers::qos_trunk::sync_fip_qos_to_ovn(&st, &deleted, true).await?;
        if let Some(rid) = &deleted.router_id {
            if let Err(e) = st
                .ovn
                .sync_floatingip_disassociate(rid, &deleted.floating_ip_address)
                .await
            {
                error!(fip_id = %deleted.id, router_id = %rid, error = %e, "OVN sync_floatingip_disassociate failed on delete");
                return Err(ApiError::from(e));
            }
            st.metrics.inc_ovn();
        }
    }
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Floating IP Port Forwardings ---

/// Parses either an explicit integer port or a `"start:end"` (or `"port"`) range string.
pub fn parse_port_range(
    single: Option<i64>,
    range_str: Option<&str>,
    label: &str,
) -> Result<Option<(i32, i32)>, ApiError> {
    if let Some(raw) = range_str.map(str::trim).filter(|s| !s.is_empty()) {
        let (start_s, end_s) = raw.split_once(':').unwrap_or((raw, raw));
        let start = start_s
            .trim()
            .parse::<i32>()
            .map_err(|_| ApiError::bad_request(format!("Invalid {label} range '{raw}'")))?;
        let end = end_s
            .trim()
            .parse::<i32>()
            .map_err(|_| ApiError::bad_request(format!("Invalid {label} range '{raw}'")))?;
        if !(1..=65535).contains(&start) || !(1..=65535).contains(&end) || start > end {
            return Err(ApiError::bad_request(format!(
                "Invalid {label} range '{raw}' (must be 1..=65535 with start <= end)"
            )));
        }
        return Ok(Some((start, end)));
    }
    if let Some(port) = single {
        if !(1..=65535).contains(&port) {
            return Err(ApiError::bad_request(format!(
                "Invalid {label} {port} (must be 1..=65535)"
            )));
        }
        return Ok(Some((port as i32, port as i32)));
    }
    Ok(None)
}

fn pf_json_to_ovn_spec(
    pf: &Value,
    fip_id: &str,
    floating_ip_address: &str,
    router_id: &str,
) -> neutron_ovn::OvnPortForwardingSpec {
    neutron_ovn::pf_value_to_ovn_spec(pf, fip_id, floating_ip_address, router_id)
}

/// Replaces an existing OVN port forwarding rule with rollback: if upserting
/// `new_spec` fails after `old_spec` was deleted, restores `old_spec` VIPs.
pub async fn replace_port_forwarding_ovn(
    ovn: &dyn neutron_ovn::OvnBackend,
    old_spec: &neutron_ovn::OvnPortForwardingSpec,
    new_spec: &neutron_ovn::OvnPortForwardingSpec,
) -> Result<(), neutron_ovn::ovsdb::OvnError> {
    if let Err(e) = ovn.sync_port_forwarding_delete(old_spec).await {
        error!(
            fip_id = %old_spec.floatingip_id,
            pf_id = %old_spec.pf_id,
            error = %e,
            "OVN sync_port_forwarding_delete failed during update"
        );
        return Err(e);
    }
    if let Err(e) = ovn.sync_port_forwarding_upsert(new_spec).await {
        error!(
            fip_id = %new_spec.floatingip_id,
            pf_id = %new_spec.pf_id,
            error = %e,
            "OVN sync_port_forwarding_upsert failed during update; restoring old VIPs"
        );
        if let Err(rb_err) = ovn.sync_port_forwarding_upsert(old_spec).await {
            error!(
                fip_id = %old_spec.floatingip_id,
                pf_id = %old_spec.pf_id,
                error = %rb_err,
                "Rollback sync_port_forwarding_upsert(old_spec) failed"
            );
        }
        return Err(e);
    }
    Ok(())
}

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
    if fip.fixed_port_id.is_some() {
        return Err(ApiError::conflict(format!(
            "Floating IP {} is already associated with a fixed port",
            fip.id
        )));
    }
    let proto = req["protocol"].as_str().unwrap_or("tcp");
    let _ = neutron_ovn::normalize_pf_protocol(proto)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let (i_start, i_end) = parse_port_range(
        req["internal_port"].as_i64(),
        req["internal_port_range"].as_str(),
        "internal_port",
    )?
    .ok_or_else(|| ApiError::bad_request("Missing internal_port or internal_port_range"))?;
    let (e_start, e_end) = parse_port_range(
        req["external_port"].as_i64(),
        req["external_port_range"].as_str(),
        "external_port",
    )?
    .ok_or_else(|| ApiError::bad_request("Missing external_port or external_port_range"))?;
    let internal_port_id = req["internal_port_id"].as_str().unwrap_or_default();
    let internal_ip = req["internal_ip_address"].as_str().unwrap_or_default();
    // 1:1 with upstream `pf_plugin.py:391-407`: resolve and persist `router_id`
    // from the internal port/subnet when the floating IP is unassociated.
    let (router_id, assigned_router) = if let Some(ref rid) = fip.router_id {
        (rid.clone(), false)
    } else {
        let internal_port = st.db()?.get_port(internal_port_id).await?;
        let rid = st
            .db()?
            .resolve_router_for_floatingip(
                &fip.floating_network_id,
                &internal_port,
                if internal_ip.is_empty() {
                    None
                } else {
                    Some(internal_ip)
                },
            )
            .await?;
        st.db()?.set_floatingip_router_id(&fip_id, Some(&rid)).await?;
        (rid, true)
    };
    let pf = match st
        .db()?
        .create_port_forwarding_range(
            &fip_id,
            internal_port_id,
            proto,
            internal_ip,
            i_start,
            i_end,
            e_start,
            e_end,
        )
        .await
    {
        Ok(pf) => pf,
        Err(e) => {
            if assigned_router {
                let _ = st.db()?.set_floatingip_router_id(&fip_id, None).await;
            }
            return Err(ApiError::from(e));
        }
    };
    if st.ml2.is_ovn_enabled() {
        let spec = pf_json_to_ovn_spec(&pf, &fip.id, &fip.floating_ip_address, &router_id);
        if let Err(e) = st.ovn.sync_port_forwarding_upsert(&spec).await {
            error!(fip_id = %fip.id, pf_id = ?pf["id"], error = %e, "OVN sync_port_forwarding_upsert failed; rolling back");
            if let Some(pf_id) = pf["id"].as_str() {
                let _ = st.db()?.delete_port_forwarding(&fip_id, pf_id).await;
            }
            if assigned_router {
                let _ = st.db()?.set_floatingip_router_id(&fip_id, None).await;
            }
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }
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
    let old_pf = st.db()?.get_port_forwarding(&fip_id, &pf_id).await?;
    let req = body
        .get("port_forwarding")
        .ok_or_else(|| ApiError::bad_request("Missing 'port_forwarding' body"))?;
    if let Some(proto) = req["protocol"].as_str() {
        let _ = neutron_ovn::normalize_pf_protocol(proto)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
    }
    let int_range = parse_port_range(
        req["internal_port"].as_i64(),
        req["internal_port_range"].as_str(),
        "internal_port",
    )?;
    let ext_range = parse_port_range(
        req["external_port"].as_i64(),
        req["external_port_range"].as_str(),
        "external_port",
    )?;
    let pf = st
        .db()?
        .update_port_forwarding_range(
            &fip_id,
            &pf_id,
            req["internal_port_id"].as_str(),
            req["protocol"].as_str(),
            req["internal_ip_address"].as_str(),
            int_range.map(|(s, _)| s),
            int_range.map(|(_, e)| e),
            ext_range.map(|(s, _)| s),
            ext_range.map(|(_, e)| e),
        )
        .await?;
    if st.ml2.is_ovn_enabled() {
        if let Some(ref router_id) = fip.router_id {
            let old_spec =
                pf_json_to_ovn_spec(&old_pf, &fip.id, &fip.floating_ip_address, router_id);
            let new_spec = pf_json_to_ovn_spec(&pf, &fip.id, &fip.floating_ip_address, router_id);
            if let Err(e) = replace_port_forwarding_ovn(st.ovn.as_ref(), &old_spec, &new_spec).await
            {
                let _ = st
                    .db()?
                    .update_port_forwarding_range(
                        &fip_id,
                        &pf_id,
                        Some(old_spec.internal_port_id.as_str()),
                        Some(old_spec.protocol.as_str()),
                        Some(old_spec.internal_ip_address.as_str()),
                        Some(old_spec.internal_port_start),
                        Some(old_spec.internal_port_end),
                        Some(old_spec.external_port_start),
                        Some(old_spec.external_port_end),
                    )
                    .await;
                return Err(ApiError::from(e));
            }
            st.metrics.inc_ovn();
        }
    }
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
    let existing_pf = st.db()?.get_port_forwarding(&fip_id, &pf_id).await?;
    if st.ml2.is_ovn_enabled() {
        if let Some(ref router_id) = fip.router_id {
            let spec =
                pf_json_to_ovn_spec(&existing_pf, &fip.id, &fip.floating_ip_address, router_id);
            if let Err(e) = st.ovn.sync_port_forwarding_delete(&spec).await {
                error!(fip_id = %fip.id, pf_id = %pf_id, error = %e, "OVN sync_port_forwarding_delete failed");
                return Err(ApiError::from(e));
            }
            st.metrics.inc_ovn();
        }
    }
    st.db()?.delete_port_forwarding(&fip_id, &pf_id).await?;
    // 1:1 with upstream `pf_plugin.py`: clear `router_id` when the last port forwarding rule is removed
    // and the floating IP is not bound to a fixed port.
    if fip.fixed_port_id.is_none()
        && st
            .db()?
            .list_port_forwardings(&fip_id)
            .await
            .map(|v| v.is_empty())
            .unwrap_or(false)
    {
        let _ = st.db()?.set_floatingip_router_id(&fip_id, None).await;
    }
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
