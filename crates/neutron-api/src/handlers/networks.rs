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
use neutron_db::Ml2AllocationConfig;
use neutron_policy::PolicyTarget;
use serde_json::{Value, json};
use tracing::error;

pub async fn list_networks(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_network", &PolicyTarget::default()).await?;
    let pid = auth.identity.project_id.as_deref();
    let rbac_shared = if !auth.is_admin
        && let Some(p) = pid
    {
        st.db()?
            .list_rbac_shared_network_ids_for_project(p)
            .await
            .unwrap_or_default()
    } else {
        std::collections::HashSet::new()
    };
    let nets: Vec<Value> = st
        .db()?
        .list_networks()
        .await?
        .into_iter()
        .filter(|n| {
            auth.is_admin
                || n.shared
                || n.external
                || Some(n.project_id.as_str()) == pid
                || rbac_shared.contains(&n.id)
        })
        .map(|mut n| {
            if !auth.is_admin && rbac_shared.contains(&n.id) {
                n.shared = true;
            }
            network_json(&n, &st.cfg.default_availability_zones)
        })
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
    let mut n = st.db()?.get_network(&id).await?;
    let pid = auth.identity.project_id.as_deref();
    let rbac_allowed = if !auth.is_admin && !n.shared && !n.external && Some(n.project_id.as_str()) != pid
        && let Some(p) = pid
    {
        st.db()?
            .list_rbac_shared_network_ids_for_project(p)
            .await
            .map(|s| s.contains(&n.id))
            .unwrap_or(false)
    } else {
        false
    };
    if !auth.is_admin && !n.shared && !n.external && Some(n.project_id.as_str()) != pid && !rbac_allowed {
        return Err(ApiError::not_found(format!("Network {id}")));
    }
    if !auth.is_admin && rbac_allowed {
        n.shared = true;
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "network": network_json(&n, &st.cfg.default_availability_zones) })),
    ))
}

fn parse_and_validate_mtu(val: Option<&Value>, default_mtu: Option<i32>) -> Result<Option<i32>, ApiError> {
    let Some(v) = val else {
        return Ok(default_mtu);
    };
    if v.is_null() {
        return Ok(default_mtu);
    }
    let parsed = if let Some(n) = v.as_i64() {
        n
    } else if let Some(s) = v.as_str() {
        s.trim()
            .parse::<i64>()
            .map_err(|_| ApiError::bad_request(format!("Invalid input for mtu: '{s}' is not an integer")))?
    } else {
        return Err(ApiError::bad_request("Invalid input for mtu: must be an integer"));
    };
    if !(68..=65535).contains(&parsed) {
        return Err(ApiError::bad_request(format!(
            "Invalid input for mtu: {parsed} must be between 68 and 65535"
        )));
    }
    Ok(Some(parsed as i32))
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

    // Attribute-level RBAC enforcement (prevent non-admin spoofing of provider/external attributes)
    if req.get("provider:network_type").is_some_and(|v| !v.is_null())
        || req.get("provider:physical_network").is_some_and(|v| !v.is_null())
        || req.get("provider:segmentation_id").is_some_and(|v| !v.is_null())
    {
        authenticate_and_enforce(
            &st,
            &headers,
            "create_network:provider:network_type",
            &PolicyTarget::default(),
        )
        .await?;
    }
    if req.get("router:external").and_then(|v| v.as_bool()) == Some(true) {
        authenticate_and_enforce(
            &st,
            &headers,
            "create_network:router:external",
            &PolicyTarget::default(),
        )
        .await?;
    }

    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    // 1:1 with `securitygroups_db.py:1171-1179` (`@registry.receives(resources.NETWORK, [events.BEFORE_CREATE])`).
    crate::handlers::security_groups::ensure_project_default_sg_synced(&st, pid).await;
    let name = req["name"].as_str().unwrap_or("");
    let desc = req["description"].as_str().unwrap_or("");
    let admin_up = req["admin_state_up"].as_bool().unwrap_or(true);
    let shared = req["shared"].as_bool().unwrap_or(false);
    let external = req["router:external"].as_bool().unwrap_or(false);
    let mtu = parse_and_validate_mtu(req.get("mtu"), Some(st.cfg.global_physnet_mtu))?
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
    let ml2_cfg = Ml2AllocationConfig {
        type_drivers: &st.cfg.type_drivers,
        flat_networks: &st.cfg.flat_networks,
        network_vlan_ranges: &st.cfg.network_vlan_ranges,
        geneve_vni_ranges: &st.cfg.geneve_vni_ranges,
        vxlan_vni_ranges: &st.cfg.vxlan_vni_ranges,
        gre_tunnel_id_ranges: &st.cfg.gre_tunnel_id_ranges,
    };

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
            &ml2_cfg,
        )
        .await?;
    if st.ml2.is_ovn_enabled() {
        let seg = n.segments.first();
        if let Err(e) = st
            .ovn
            .sync_network_create(
                &n.id,
                &n.name,
                seg.map(|s| s.network_type.as_str()),
                seg.and_then(|s| s.physical_network.as_deref()),
                seg.and_then(|s| s.segmentation_id),
            )
            .await
        {
            error!(network_id = %n.id, error = %e, "OVN sync_network_create failed; rolling back DB record");
            if let Err(rb_err) = st.db()?.delete_network(&n.id).await {
                error!(network_id = %n.id, error = %rb_err, "Rollback delete_network failed");
            }
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }

    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "network": network_json(&n, &st.cfg.default_availability_zones) })),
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
    if req.get("router:external").is_some_and(|v| !v.is_null()) {
        authenticate_and_enforce(
            &st,
            &headers,
            "update_network:router:external",
            &PolicyTarget::default().with("project_id", existing.project_id.clone()),
        )
        .await?;
    }
    let dns_domain = req
        .get("dns_domain")
        .map(|v| if v.is_null() { None } else { v.as_str() });
    let qos_policy_id = req
        .get("qos_policy_id")
        .map(|v| if v.is_null() { None } else { v.as_str() });
    let mtu = parse_and_validate_mtu(req.get("mtu"), None)?;
    let n = st
        .db()?
        .update_network(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["admin_state_up"].as_bool(),
            req["shared"].as_bool(),
            req["router:external"].as_bool(),
            mtu,
            req["port_security_enabled"].as_bool(),
            dns_domain,
            qos_policy_id,
        )
        .await?;
    if st.ml2.is_ovn_enabled() {
        if let Err(e) = st
            .ovn
            .sync_network_update(&n.id, &n.name, n.revision_number)
            .await
        {
            error!(network_id = %n.id, error = %e, "OVN sync_network_update failed");
            return Err(ApiError::from(e));
        }
        if qos_policy_id.is_some() && existing.qos_policy_id != n.qos_policy_id {
            let db = st.db()?;
            let net_ports: Vec<_> = db
                .list_ports()
                .await?
                .into_iter()
                .filter(|p| p.network_id == n.id && p.qos_policy_id.is_none())
                .collect();
            for port in &net_ports {
                crate::handlers::qos_trunk::sync_port_qos_to_ovn(&st, port).await?;
            }
        }
        st.metrics.inc_ovn();
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "network": network_json(&n, &st.cfg.default_availability_zones) })),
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
    let subnet_ids: Vec<String> = st
        .db()?
        .list_subnets()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.network_id == id)
        .map(|s| s.id)
        .collect();
    st.db()?.delete_network(&id).await?;
    if st.ml2.is_ovn_enabled() {
        for sid in subnet_ids {
            if let Err(e) = st.ovn.sync_subnet_dhcp_delete(&sid).await {
                error!(network_id = %id, subnet_id = %sid, error = %e, "OVN sync_subnet_dhcp_delete failed");
            }
        }
        if let Err(e) = st.ovn.sync_network_delete(&id).await {
            error!(network_id = %id, error = %e, "OVN sync_network_delete failed");
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_segments(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_segment", &PolicyTarget::default()).await?;
    let segs: Vec<Value> = st
        .db()?
        .list_segments()
        .await?
        .into_iter()
        .map(|s| json!(s))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "segments": filter_json_list(segs, &params) })),
    ))
}

pub async fn get_segment(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_segment", &PolicyTarget::default()).await?;
    let seg = st.db()?.get_segment(&id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "segment": seg })),
    ))
}

pub async fn create_segment(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "create_segment", &PolicyTarget::default()).await?;
    let req = body
        .get("segment")
        .ok_or_else(|| ApiError::bad_request("Missing 'segment' body"))?;
    let network_id = req["network_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing segment.network_id"))?;
    let network_type = req["network_type"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing segment.network_type"))?;
    let seg = st
        .db()?
        .create_segment(
            network_id,
            network_type,
            req["physical_network"].as_str(),
            req["segmentation_id"].as_i64().map(|v| v as i32),
            req["name"].as_str(),
            req["description"].as_str().unwrap_or(""),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "segment": seg })),
    ))
}

pub async fn update_segment(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_segment", &PolicyTarget::default()).await?;
    let req = body
        .get("segment")
        .ok_or_else(|| ApiError::bad_request("Missing 'segment' body"))?;
    let seg = st
        .db()?
        .update_segment(&id, req["name"].as_str(), req["description"].as_str())
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "segment": seg })),
    ))
}

pub async fn delete_segment(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_segment", &PolicyTarget::default()).await?;
    st.db()?.delete_segment(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_network_ip_availabilities(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_network_ip_availability", &PolicyTarget::default()).await?;
    let list = st.db()?.network_ip_availabilities().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "network_ip_availabilities": filter_json_list(list, &params) })),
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
    Query(params): Query<Vec<(String, String)>>,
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
        Json(json!({ "availability_zones": filter_json_list(azs, &params) })),
    ))
}

pub async fn list_network_segment_ranges(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_network_segment_range", &PolicyTarget::default()).await?;
    let list = st.db()?.list_network_segment_ranges().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "network_segment_ranges": filter_json_list(list, &params) })),
    ))
}

pub async fn get_network_segment_range(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_network_segment_range", &PolicyTarget::default()).await?;
    let item = st.db()?.get_network_segment_range(&id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "network_segment_range": item })),
    ))
}

pub async fn create_network_segment_range(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_network_segment_range", &PolicyTarget::default()).await?;
    let req = body
        .get("network_segment_range")
        .ok_or_else(|| ApiError::bad_request("Missing 'network_segment_range' body"))?;
    let net_type = req["network_type"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing network_segment_range.network_type"))?;
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .unwrap_or(auth.project_id()?);
    let item = st
        .db()?
        .create_network_segment_range(
            pid,
            req["name"].as_str().unwrap_or(""),
            req["shared"].as_bool().unwrap_or(false),
            net_type,
            req["physical_network"].as_str(),
            req["minimum"].as_i64().map(|v| v as i32),
            req["maximum"].as_i64().map(|v| v as i32),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "network_segment_range": item })),
    ))
}

pub async fn update_network_segment_range(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_network_segment_range", &PolicyTarget::default()).await?;
    let req = body
        .get("network_segment_range")
        .ok_or_else(|| ApiError::bad_request("Missing 'network_segment_range' body"))?;
    let item = st
        .db()?
        .update_network_segment_range(
            &id,
            req["name"].as_str(),
            req["minimum"].as_i64().map(|v| v as i32),
            req["maximum"].as_i64().map(|v| v as i32),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "network_segment_range": item })),
    ))
}

pub async fn delete_network_segment_range(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_network_segment_range", &PolicyTarget::default()).await?;
    st.db()?.delete_network_segment_range(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_floatingip_pools(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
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
        Json(json!({ "floatingip_pools": filter_json_list(pools, &params) })),
    ))
}

pub async fn get_auto_allocated_topology(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_auto_allocated_topology", &PolicyTarget::default()).await?;
    if !auth.is_owner(&project_id) {
        return Err(ApiError::forbidden("Not allowed to view auto-allocated topology for another project"));
    }
    let topo = st.db()?.get_auto_allocated_topology(&project_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "auto_allocated_topology": topo })),
    ))
}

pub async fn delete_auto_allocated_topology(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_auto_allocated_topology", &PolicyTarget::default()).await?;
    if !auth.is_owner(&project_id) {
        return Err(ApiError::forbidden("Not allowed to delete auto-allocated topology for another project"));
    }
    st.db()?.delete_auto_allocated_topology(&project_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}
