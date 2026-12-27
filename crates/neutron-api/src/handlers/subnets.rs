use crate::{
    authz::{authenticate_and_enforce, standard_headers},
    error::ApiError,
    state::SharedState,
    views::{address_scope_json, filter_json_list, subnet_json, subnetpool_json},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use neutron_db::{AllocationPool, HostRoute, SubnetRecord};
use neutron_ovn::OvnSubnetDhcpSpec;
use neutron_policy::PolicyTarget;
use serde_json::{Value, json};
use tracing::error;

async fn ensure_metadata_port_for_subnet(st: &SharedState, s: &SubnetRecord) {
    if !st.cfg.ovn_metadata_enabled || s.ip_version != 4 || !s.enable_dhcp {
        return;
    }
    let Ok(db) = st.db() else { return };
    let Ok(net) = db.get_network(&s.network_id).await else {
        return;
    };
    let existing = db
        .list_ports()
        .await
        .unwrap_or_default()
        .into_iter()
        .find(|p| p.network_id == s.network_id && p.device_owner == "network:distributed");
    if let Some(meta_port) = existing {
        if meta_port.fixed_ips.iter().any(|f| f.subnet_id == s.id) {
            return;
        }
        if let Ok(updated) = db
            .add_port_fixed_ip(&meta_port.id, &s.id, &s.network_id)
            .await
        {
            if st.ml2.is_ovn_enabled() {
                let spec = crate::handlers::ports::build_ovn_port_spec(st, &updated).await;
                if let Err(e) = st.ovn.sync_port_update(&spec).await {
                    error!(port_id = %updated.id, subnet_id = %s.id, error = %e, "OVN sync_port_update failed for metadata port");
                }
                st.metrics.inc_ovn();
            }
        }
        return;
    }
    let device_id = format!("ovnmeta-{}", s.network_id);
    let fixed_ips = [json!({ "subnet_id": s.id })];
    if let Ok(meta_port) = db
        .create_port(
            &net.project_id,
            &s.network_id,
            "",
            "",
            None,
            true,
            &device_id,
            "network:distributed",
            Some(&fixed_ips),
            Some(&[]),
            Some(false),
            None,
            None,
            None,
            &[],
        )
        .await
    {
        if st.ml2.is_ovn_enabled() {
            let spec = crate::handlers::ports::build_ovn_port_spec(st, &meta_port).await;
            if let Err(e) = st.ovn.sync_port_create(&spec).await {
                error!(port_id = %meta_port.id, subnet_id = %s.id, error = %e, "OVN sync_port_create failed for metadata port");
            }
            st.metrics.inc_ovn();
        }
    }
}

async fn cleanup_metadata_port_for_subnet(st: &SharedState, network_id: &str, subnet_id: &str) {
    let Ok(db) = st.db() else { return };
    let meta_ports: Vec<_> = db
        .list_ports()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|p| {
            p.network_id == network_id
                && p.device_owner == "network:distributed"
                && p.fixed_ips.iter().any(|f| f.subnet_id == subnet_id)
        })
        .collect();
    for mp in meta_ports {
        if mp.fixed_ips.len() <= 1 {
            if db.delete_port(&mp.id).await.is_ok() && st.ml2.is_ovn_enabled() {
                if let Err(e) = st.ovn.sync_port_delete(&mp.id, &mp.network_id).await {
                    error!(port_id = %mp.id, subnet_id = %subnet_id, error = %e, "OVN sync_port_delete failed for metadata port");
                }
                st.metrics.inc_ovn();
            }
        } else if let Ok(updated) = db.remove_port_fixed_ip_for_subnet(&mp.id, subnet_id).await
            && st.ml2.is_ovn_enabled()
        {
            let spec = crate::handlers::ports::build_ovn_port_spec(st, &updated).await;
            if let Err(e) = st.ovn.sync_port_update(&spec).await {
                error!(port_id = %updated.id, subnet_id = %subnet_id, error = %e, "OVN sync_port_update failed during metadata port cleanup");
            }
            st.metrics.inc_ovn();
        }
    }
}

async fn sync_subnet_dhcp_to_ovn(st: &SharedState, s: &SubnetRecord) -> Result<(), ApiError> {
    if !st.ml2.is_ovn_enabled() {
        return Ok(());
    }
    let db = st.db()?;
    let mtu = match db.get_network(&s.network_id).await {
        Ok(net) => {
            if net.mtu > 0 {
                Some(net.mtu)
            } else {
                match net.segments.first().map(|seg| seg.network_type.as_str()) {
                    Some("vlan") | Some("flat") => Some(1500),
                    _ => Some(1442),
                }
            }
        }
        Err(_) => Some(1442),
    };
    let all_ports = db.list_ports().await.unwrap_or_default();
    let metadata_ip = all_ports
        .iter()
        .find(|p| p.network_id == s.network_id && p.device_owner == "network:distributed")
        .and_then(|p| p.fixed_ips.iter().find(|ip| ip.subnet_id == s.id))
        .map(|ip| ip.ip_address.clone());
    let port_ids: Vec<String> = all_ports
        .into_iter()
        .filter(|p| {
            p.network_id == s.network_id
                && p.fixed_ips.iter().any(|ip| ip.subnet_id == s.id)
                && !p.device_owner.starts_with("network:")
        })
        .map(|p| p.id)
        .collect();
    let spec = OvnSubnetDhcpSpec {
        subnet_id: s.id.clone(),
        network_id: s.network_id.clone(),
        cidr: s.cidr.clone(),
        ip_version: s.ip_version,
        gateway_ip: s.gateway_ip.clone(),
        metadata_ip,
        enable_dhcp: s.enable_dhcp,
        dns_nameservers: s.dns_nameservers.clone(),
        host_routes: s
            .host_routes
            .iter()
            .map(|r| (r.destination.clone(), r.nexthop.clone()))
            .collect(),
        mtu,
        revision_number: s.revision_number,
        port_ids,
    };
    if let Err(e) = st.ovn.sync_subnet_dhcp(&spec).await {
        error!(subnet_id = %s.id, error = %e, "OVN sync_subnet_dhcp failed");
        return Err(ApiError::from(e));
    }
    Ok(())
}

pub async fn list_subnets(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_subnet", &PolicyTarget::default()).await?;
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
    let nets = st.db()?.list_networks().await?;
    let visible_nets: std::collections::HashSet<String> = nets
        .into_iter()
        .filter(|n| {
            auth.is_admin
                || n.shared
                || n.external
                || Some(n.project_id.as_str()) == pid
                || rbac_shared.contains(&n.id)
        })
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
    let auth = authenticate_and_enforce(&st, &headers, "get_subnet", &PolicyTarget::default()).await?;
    let s = st.db()?.get_subnet(&id).await?;
    if !auth.is_owner(&s.project_id) {
        let net = st.db()?.get_network(&s.network_id).await?;
        let rbac_allowed = if !net.shared && !net.external && !auth.is_owner(&net.project_id)
            && let Some(p) = auth.identity.project_id.as_deref()
        {
            st.db()?
                .list_rbac_shared_network_ids_for_project(p)
                .await
                .map(|ids| ids.contains(&net.id))
                .unwrap_or(false)
        } else {
            false
        };
        if !net.shared && !net.external && !auth.is_owner(&net.project_id) && !rbac_allowed {
            return Err(ApiError::not_found(format!("Subnet {id}")));
        }
    }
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
    let net = st.db()?.get_network(network_id).await?;
    if !auth.is_owner(&net.project_id) {
        return Err(ApiError::forbidden(format!(
            "Not allowed to create subnet on network {network_id}"
        )));
    }
    let cidr = req["cidr"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing subnet.cidr"))?;
    let parsed_cidr: ipnet::IpNet = cidr.parse().map_err(|_| {
        ApiError::bad_request(format!("Invalid subnet CIDR '{cidr}'."))
    })?;
    let name = req["name"].as_str().unwrap_or("");
    let desc = req["description"].as_str().unwrap_or("");
    let ip_version = req["ip_version"].as_i64().unwrap_or(4) as i32;
    let cidr_ver = if matches!(parsed_cidr, ipnet::IpNet::V4(_)) { 4 } else { 6 };
    if ip_version != cidr_ver {
        return Err(ApiError::bad_request(format!(
            "Subnet CIDR '{cidr}' IP version ({cidr_ver}) does not match ip_version ({ip_version})."
        )));
    }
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
    if s.enable_dhcp {
        ensure_metadata_port_for_subnet(&st, &s).await;
        if let Err(e) = sync_subnet_dhcp_to_ovn(&st, &s).await {
            error!(subnet_id = %s.id, "Rolling back subnet after OVN DHCP sync failure");
            cleanup_metadata_port_for_subnet(&st, &s.network_id, &s.id).await;
            if let Err(rb_err) = st.db()?.delete_subnet(&s.id).await {
                error!(subnet_id = %s.id, error = %rb_err, "Rollback delete_subnet failed");
            }
            return Err(e);
        }
    }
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
    let auth = authenticate_and_enforce(&st, &headers, "update_subnet", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_subnet(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update subnet"));
    }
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
    if s.enable_dhcp {
        ensure_metadata_port_for_subnet(&st, &s).await;
    } else if existing.enable_dhcp {
        cleanup_metadata_port_for_subnet(&st, &s.network_id, &s.id).await;
    }
    sync_subnet_dhcp_to_ovn(&st, &s).await?;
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
    let auth = authenticate_and_enforce(&st, &headers, "delete_subnet", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_subnet(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete subnet"));
    }
    cleanup_metadata_port_for_subnet(&st, &existing.network_id, &id).await;
    st.db()?.delete_subnet(&id).await?;
    if st.ml2.is_ovn_enabled() {
        if let Err(e) = st.ovn.sync_subnet_dhcp_delete(&id).await {
            error!(subnet_id = %id, error = %e, "OVN sync_subnet_dhcp_delete failed");
            return Err(ApiError::from(e));
        }
    }
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- SubnetPools ---

pub async fn list_subnetpools(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_subnetpool", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_subnetpools()
        .await?
        .into_iter()
        .filter(|sp| auth.is_owner(&sp.project_id) || sp.shared)
        .map(|sp| subnetpool_json(&sp))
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
    let auth = authenticate_and_enforce(&st, &headers, "get_subnetpool", &PolicyTarget::default()).await?;
    let sp = st.db()?.get_subnetpool(&id).await?;
    if !auth.is_owner(&sp.project_id) && !sp.shared {
        return Err(ApiError::not_found(format!("SubnetPool {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "subnetpool": subnetpool_json(&sp) })),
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
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    let sp = st
        .db()?
        .create_subnetpool(
            pid,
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
        Json(json!({ "subnetpool": subnetpool_json(&sp) })),
    ))
}

pub async fn update_subnetpool(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_subnetpool", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_subnetpool(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update subnetpool"));
    }
    let req = body
        .get("subnetpool")
        .ok_or_else(|| ApiError::bad_request("Missing 'subnetpool' body"))?;
    let prefixes: Option<Vec<String>> = req
        .get("prefixes")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect());
    let scope_opt = req.get("address_scope_id").map(|v| v.as_str());
    let sp = st
        .db()?
        .update_subnetpool(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            prefixes.as_deref(),
            req["default_prefixlen"].as_i64().map(|v| v as i32),
            req["min_prefixlen"].as_i64().map(|v| v as i32),
            req["max_prefixlen"].as_i64().map(|v| v as i32),
            scope_opt,
            req["is_default"].as_bool(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "subnetpool": subnetpool_json(&sp) })),
    ))
}

pub async fn delete_subnetpool(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_subnetpool", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_subnetpool(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete subnetpool"));
    }
    st.db()?.delete_subnetpool(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn add_subnetpool_prefixes(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_subnetpool", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_subnetpool(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update subnetpool prefixes"));
    }
    let prefixes: Vec<String> = body["prefixes"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if prefixes.is_empty() {
        return Err(ApiError::bad_request("Missing 'prefixes' array"));
    }
    let sp = st.db()?.add_subnetpool_prefixes(&id, &prefixes).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "prefixes": sp.prefixes })),
    ))
}

pub async fn remove_subnetpool_prefixes(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_subnetpool", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_subnetpool(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update subnetpool prefixes"));
    }
    let prefixes: Vec<String> = body["prefixes"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if prefixes.is_empty() {
        return Err(ApiError::bad_request("Missing 'prefixes' array"));
    }
    let sp = st.db()?.remove_subnetpool_prefixes(&id, &prefixes).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "prefixes": sp.prefixes })),
    ))
}

pub async fn onboard_network_subnets(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "onboard_network_subnets", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_subnetpool(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to onboard subnets onto subnetpool"));
    }
    let network_id = body["network_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing 'network_id'"))?;
    let net = st.db()?.get_network(network_id).await?;
    if !auth.is_owner(&net.project_id) {
        return Err(ApiError::forbidden("Not allowed to onboard subnets from this network"));
    }
    let onboarded = st.db()?.onboard_network_subnets(&id, network_id).await?;
    let out: Vec<Value> = onboarded
        .into_iter()
        .map(|(sid, cidr)| json!({ "id": sid, "cidr": cidr }))
        .collect();
    Ok((StatusCode::OK, standard_headers(), Json(Value::Array(out))))
}

// --- Address Scopes ---

pub async fn list_address_scopes(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_address_scope", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_address_scopes()
        .await?
        .into_iter()
        .filter(|a| auth.is_owner(&a.project_id) || a.shared)
        .map(|a| address_scope_json(&a))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "address_scopes": filter_json_list(list, &params) })),
    ))
}

pub async fn get_address_scope(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_address_scope", &PolicyTarget::default()).await?;
    let a = st.db()?.get_address_scope(&id).await?;
    if !auth.is_owner(&a.project_id) && !a.shared {
        return Err(ApiError::not_found(format!("AddressScope {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "address_scope": address_scope_json(&a) })),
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
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    let a = st
        .db()?
        .create_address_scope(
            pid,
            req["name"].as_str().unwrap_or(""),
            req["ip_version"].as_i64().unwrap_or(4) as i32,
            req["shared"].as_bool().unwrap_or(false),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "address_scope": address_scope_json(&a) })),
    ))
}

pub async fn update_address_scope(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_address_scope", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_address_scope(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update address scope"));
    }
    let req = body
        .get("address_scope")
        .ok_or_else(|| ApiError::bad_request("Missing 'address_scope' body"))?;
    let a = st
        .db()?
        .update_address_scope(&id, req["name"].as_str(), req["shared"].as_bool())
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "address_scope": address_scope_json(&a) })),
    ))
}

pub async fn delete_address_scope(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_address_scope", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_address_scope(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete address scope"));
    }
    st.db()?.delete_address_scope(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}
