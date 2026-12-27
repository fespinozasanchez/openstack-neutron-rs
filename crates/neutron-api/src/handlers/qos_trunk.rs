use crate::{
    authz::{authenticate_and_enforce, standard_headers},
    error::ApiError,
    state::SharedState,
    views::{filter_json_list, qos_policy_json, trunk_json},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use neutron_db::{FloatingIpRecord, PortRecord, RouterRecord, SubPortRecord};
use neutron_ovn::{
    OvnFipQosSpec, OvnPortQosSpec, OvnQosRuleSet, OvnRouterGwQosSpec, OvnSubPortSpec,
};
use neutron_policy::PolicyTarget;
use serde_json::{Value, json};
use tracing::error;

pub use neutron_ovn::qos_rules_from_policy_json;

pub(crate) async fn sync_port_qos_to_ovn(
    st: &SharedState,
    port: &PortRecord,
) -> Result<(), ApiError> {
    if !st.ml2.is_ovn_enabled() {
        return Ok(());
    }
    // Skip network device ports and external SR-IOV ports (matching upstream OVNClientQosExtension).
    if port.device_owner.starts_with("network:") || port.binding_vnic_type == "direct" {
        return Ok(());
    }
    let db = st.db()?;
    let is_physical_network = match db.get_network(&port.network_id).await {
        Ok(net) => net
            .segments
            .iter()
            .any(|s| matches!(s.network_type.as_str(), "flat" | "vlan")),
        Err(_) => false,
    };
    let effective_policy_id = port
        .qos_policy_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            port.qos_network_policy_id
                .as_deref()
                .filter(|s| !s.is_empty())
        });
    let rules = match effective_policy_id {
        Some(pid) => {
            let pol = db.get_qos_policy(pid).await?;
            qos_rules_from_policy_json(&pol.rules)
        }
        None => OvnQosRuleSet::default(),
    };
    let spec = OvnPortQosSpec {
        port_id: port.id.clone(),
        network_id: port.network_id.clone(),
        is_physical_network,
        rules,
    };
    if let Err(e) = st.ovn.sync_port_qos(&spec).await {
        error!(port_id = %port.id, error = %e, "OVN sync_port_qos failed");
        return Err(ApiError::from(e));
    }
    st.metrics.inc_ovn();
    Ok(())
}

pub(crate) async fn sync_fip_qos_to_ovn(
    st: &SharedState,
    fip: &FloatingIpRecord,
    clear_only: bool,
) -> Result<(), ApiError> {
    if !st.ml2.is_ovn_enabled() {
        return Ok(());
    }
    let db = st.db()?;
    let (gw_port_id, rules) = if clear_only {
        (None, OvnQosRuleSet::default())
    } else if let Some(rid) = fip.router_id.as_deref().filter(|s| !s.is_empty()) {
        let gw_port = db.get_router(rid).await.ok().and_then(|r| r.gw_port_id);
        let net_qos_id = db
            .get_network(&fip.floating_network_id)
            .await
            .ok()
            .and_then(|n| n.qos_policy_id);
        let effective_policy_id = fip
            .qos_policy_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| net_qos_id.as_deref().filter(|s| !s.is_empty()));
        let rules = match effective_policy_id {
            Some(pid) => {
                let pol = db.get_qos_policy(pid).await?;
                qos_rules_from_policy_json(&pol.rules)
            }
            None => OvnQosRuleSet::default(),
        };
        (gw_port, rules)
    } else {
        (None, OvnQosRuleSet::default())
    };
    let spec = OvnFipQosSpec {
        fip_id: fip.id.clone(),
        network_id: fip.floating_network_id.clone(),
        router_id: if clear_only {
            None
        } else {
            fip.router_id.clone()
        },
        gw_port_id,
        floating_ip_address: fip.floating_ip_address.clone(),
        fixed_port_id: fip.fixed_port_id.clone(),
        is_distributed: false,
        rules,
    };
    if let Err(e) = st.ovn.sync_fip_qos(&spec).await {
        error!(fip_id = %fip.id, error = %e, "OVN sync_fip_qos failed");
        return Err(ApiError::from(e));
    }
    st.metrics.inc_ovn();
    Ok(())
}

pub(crate) async fn sync_router_gw_qos_to_ovn(
    st: &SharedState,
    router: &RouterRecord,
    clear_gw_network_id: Option<&str>,
) -> Result<(), ApiError> {
    if !st.ml2.is_ovn_enabled() {
        return Ok(());
    }
    let db = st.db()?;
    if let Some(old_net_id) = clear_gw_network_id.filter(|s| !s.is_empty()) {
        let clear_spec = OvnRouterGwQosSpec {
            router_id: router.id.clone(),
            gw_port_id: None,
            gw_network_id: Some(old_net_id.to_string()),
            rules: OvnQosRuleSet::default(),
        };
        if let Err(e) = st.ovn.sync_router_gw_qos(&clear_spec).await {
            error!(router_id = %router.id, gw_network_id = %old_net_id, error = %e, "OVN sync_router_gw_qos clear failed");
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
        return Ok(());
    }
    let gw_net_id = router
        .external_gateway_info
        .as_ref()
        .and_then(|g| g["network_id"].as_str())
        .filter(|s| !s.is_empty());
    let Some(gw_net_id) = gw_net_id else {
        return Ok(());
    };
    let net_qos_id = db
        .get_network(gw_net_id)
        .await
        .ok()
        .and_then(|n| n.qos_policy_id);
    let gw_qos_id = router
        .external_gateway_info
        .as_ref()
        .and_then(|g| g["qos_policy_id"].as_str())
        .filter(|s| !s.is_empty());
    let effective_policy_id = gw_qos_id.or_else(|| net_qos_id.as_deref().filter(|s| !s.is_empty()));
    let rules = match effective_policy_id {
        Some(pid) => {
            let pol = db.get_qos_policy(pid).await?;
            qos_rules_from_policy_json(&pol.rules)
        }
        None => OvnQosRuleSet::default(),
    };
    let spec = OvnRouterGwQosSpec {
        router_id: router.id.clone(),
        gw_port_id: router.gw_port_id.clone(),
        gw_network_id: Some(gw_net_id.to_string()),
        rules,
    };
    if let Err(e) = st.ovn.sync_router_gw_qos(&spec).await {
        error!(router_id = %router.id, error = %e, "OVN sync_router_gw_qos failed");
        return Err(ApiError::from(e));
    }
    st.metrics.inc_ovn();
    Ok(())
}

pub(crate) async fn sync_qos_policy_ports_to_ovn(
    st: &SharedState,
    policy_id: &str,
) -> Result<(), ApiError> {
    if !st.ml2.is_ovn_enabled() {
        return Ok(());
    }
    let db = st.db()?;
    let port_ids = db.list_port_ids_using_qos_policy(policy_id).await?;
    for port_id in port_ids {
        let port = match db.get_port(&port_id).await {
            Ok(p) => p,
            Err(_) => continue,
        };
        sync_port_qos_to_ovn(st, &port).await?;
    }
    Ok(())
}

fn all_qos_rule_types() -> Vec<Value> {
    vec![
        json!({ "type": "bandwidth_limit", "drivers": [{ "name": "ovn", "supported_parameters": [] }] }),
        json!({ "type": "dscp_marking", "drivers": [{ "name": "ovn", "supported_parameters": [] }] }),
        json!({ "type": "minimum_bandwidth", "drivers": [{ "name": "ovn", "supported_parameters": [] }] }),
        json!({ "type": "minimum_packet_rate", "drivers": [{ "name": "ovn", "supported_parameters": [] }] }),
        json!({ "type": "packet_rate_limit", "drivers": [{ "name": "ovn", "supported_parameters": [] }] }),
    ]
}

pub async fn list_qos_policies(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_qos_policies()
        .await?
        .into_iter()
        .filter(|q| auth.is_owner(&q.project_id) || q.shared)
        .map(|q| qos_policy_json(&q))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "policies": filter_json_list(list, &params) })),
    ))
}

pub async fn get_qos_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let q = st.db()?.get_qos_policy(&id).await?;
    if !auth.is_owner(&q.project_id) && !q.shared {
        return Err(ApiError::not_found(format!("QoS policy {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "policy": qos_policy_json(&q) })),
    ))
}

pub async fn create_qos_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_qos_policy", &PolicyTarget::default()).await?;
    let req = body
        .get("policy")
        .ok_or_else(|| ApiError::bad_request("Missing 'policy' body"))?;
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    let q = st
        .db()?
        .create_qos_policy(
            pid,
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            req["shared"].as_bool().unwrap_or(false),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "policy": qos_policy_json(&q) })),
    ))
}

pub async fn update_qos_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_qos_policy(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update QoS policy"));
    }
    let req = body
        .get("policy")
        .ok_or_else(|| ApiError::bad_request("Missing 'policy' body"))?;
    let q = st
        .db()?
        .update_qos_policy(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["shared"].as_bool(),
            req["is_default"].as_bool(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "policy": qos_policy_json(&q) })),
    ))
}

pub async fn delete_qos_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_qos_policy", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_qos_policy(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete QoS policy"));
    }
    st.db()?.delete_qos_policy(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_qos_rule_types(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_rule_type", &PolicyTarget::default()).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "rule_types": filter_json_list(all_qos_rule_types(), &params) })),
    ))
}

pub async fn get_qos_rule_type(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(rule_type): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_rule_type", &PolicyTarget::default()).await?;
    let item = all_qos_rule_types()
        .into_iter()
        .find(|r| r["type"].as_str() == Some(rule_type.as_str()))
        .ok_or_else(|| ApiError::not_found(format!("QoS rule type {rule_type}")))?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "rule_type": item })),
    ))
}

pub async fn list_qos_bandwidth_rules(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("QoS policy {policy_id}")));
    }
    let list = st.db()?.list_qos_bandwidth_rules(&policy_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "bandwidth_limit_rules": filter_json_list(list, &params) })),
    ))
}

pub async fn get_qos_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("QoS policy {policy_id}")));
    }
    let r = st.db()?.get_qos_bandwidth_rule(&policy_id, &rule_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "bandwidth_limit_rule": r })),
    ))
}

pub async fn create_qos_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("bandwidth_limit_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'bandwidth_limit_rule'"))?;
    let r = st
        .db()?
        .create_qos_bandwidth_rule(
            &policy_id,
            req["max_kbps"].as_i64().unwrap_or(0) as i32,
            req["max_burst_kbps"].as_i64().unwrap_or(0) as i32,
            req["direction"].as_str().unwrap_or("egress"),
        )
        .await?;
    if let Err(e) = sync_qos_policy_ports_to_ovn(&st, &policy_id).await {
        if let Some(rid) = r["id"].as_str() {
            let _ = st.db()?.delete_qos_rule("bandwidth_limit_rules", &policy_id, rid).await;
        }
        return Err(e);
    }
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "bandwidth_limit_rule": r })),
    ))
}

pub async fn update_qos_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("bandwidth_limit_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'bandwidth_limit_rule'"))?;
    let r = st
        .db()?
        .update_qos_bandwidth_rule(
            &policy_id,
            &rule_id,
            req["max_kbps"].as_i64().map(|v| v as i32),
            req["max_burst_kbps"].as_i64().map(|v| v as i32),
            req["direction"].as_str(),
        )
        .await?;
    sync_qos_policy_ports_to_ovn(&st, &policy_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "bandwidth_limit_rule": r })),
    ))
}

pub async fn delete_qos_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    st.db()?.delete_qos_rule("bandwidth_limit_rules", &policy_id, &rule_id).await?;
    sync_qos_policy_ports_to_ovn(&st, &policy_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_qos_dscp_rules(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("QoS policy {policy_id}")));
    }
    let list = st.db()?.list_qos_dscp_rules(&policy_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "dscp_marking_rules": filter_json_list(list, &params) })),
    ))
}

pub async fn get_qos_dscp_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("QoS policy {policy_id}")));
    }
    let r = st.db()?.get_qos_dscp_rule(&policy_id, &rule_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "dscp_marking_rule": r })),
    ))
}

pub async fn create_qos_dscp_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("dscp_marking_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'dscp_marking_rule'"))?;
    let r = st
        .db()?
        .create_qos_dscp_rule(&policy_id, req["dscp_mark"].as_i64().unwrap_or(0) as i32)
        .await?;
    if let Err(e) = sync_qos_policy_ports_to_ovn(&st, &policy_id).await {
        if let Some(rid) = r["id"].as_str() {
            let _ = st.db()?.delete_qos_rule("dscp_marking_rules", &policy_id, rid).await;
        }
        return Err(e);
    }
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "dscp_marking_rule": r })),
    ))
}

pub async fn update_qos_dscp_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("dscp_marking_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'dscp_marking_rule'"))?;
    let r = st
        .db()?
        .update_qos_dscp_rule(&policy_id, &rule_id, req["dscp_mark"].as_i64().map(|v| v as i32))
        .await?;
    sync_qos_policy_ports_to_ovn(&st, &policy_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "dscp_marking_rule": r })),
    ))
}

pub async fn delete_qos_dscp_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    st.db()?.delete_qos_rule("dscp_marking_rules", &policy_id, &rule_id).await?;
    sync_qos_policy_ports_to_ovn(&st, &policy_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- QoS Minimum Bandwidth Rules ---

pub async fn list_qos_minimum_bandwidth_rules(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("QoS policy {policy_id}")));
    }
    let list = st.db()?.list_qos_minimum_bandwidth_rules(&policy_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "minimum_bandwidth_rules": filter_json_list(list, &params) })),
    ))
}

pub async fn get_qos_minimum_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("QoS policy {policy_id}")));
    }
    let r = st.db()?.get_qos_minimum_bandwidth_rule(&policy_id, &rule_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "minimum_bandwidth_rule": r })),
    ))
}

pub async fn create_qos_minimum_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("minimum_bandwidth_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'minimum_bandwidth_rule'"))?;
    let r = st
        .db()?
        .create_qos_minimum_bandwidth_rule(
            &policy_id,
            req["min_kbps"].as_i64().unwrap_or(0) as i32,
            req["direction"].as_str().unwrap_or("egress"),
        )
        .await?;
    if let Err(e) = sync_qos_policy_ports_to_ovn(&st, &policy_id).await {
        if let Some(rid) = r["id"].as_str() {
            let _ = st.db()?.delete_qos_rule("minimum_bandwidth_rules", &policy_id, rid).await;
        }
        return Err(e);
    }
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "minimum_bandwidth_rule": r })),
    ))
}

pub async fn update_qos_minimum_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("minimum_bandwidth_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'minimum_bandwidth_rule'"))?;
    let r = st
        .db()?
        .update_qos_minimum_bandwidth_rule(
            &policy_id,
            &rule_id,
            req["min_kbps"].as_i64().map(|v| v as i32),
            req["direction"].as_str(),
        )
        .await?;
    sync_qos_policy_ports_to_ovn(&st, &policy_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "minimum_bandwidth_rule": r })),
    ))
}

pub async fn delete_qos_minimum_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    st.db()?.delete_qos_rule("minimum_bandwidth_rules", &policy_id, &rule_id).await?;
    sync_qos_policy_ports_to_ovn(&st, &policy_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- QoS Minimum Packet Rate Rules ---

pub async fn list_qos_minimum_packet_rate_rules(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("QoS policy {policy_id}")));
    }
    let list = st.db()?.list_qos_minimum_packet_rate_rules(&policy_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "minimum_packet_rate_rules": filter_json_list(list, &params) })),
    ))
}

pub async fn get_qos_minimum_packet_rate_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("QoS policy {policy_id}")));
    }
    let r = st.db()?.get_qos_minimum_packet_rate_rule(&policy_id, &rule_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "minimum_packet_rate_rule": r })),
    ))
}

pub async fn create_qos_minimum_packet_rate_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("minimum_packet_rate_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'minimum_packet_rate_rule'"))?;
    let r = st
        .db()?
        .create_qos_minimum_packet_rate_rule(
            &policy_id,
            req["min_kpps"].as_i64().unwrap_or(0) as i32,
            req["direction"].as_str().unwrap_or("egress"),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "minimum_packet_rate_rule": r })),
    ))
}

pub async fn update_qos_minimum_packet_rate_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("minimum_packet_rate_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'minimum_packet_rate_rule'"))?;
    let r = st
        .db()?
        .update_qos_minimum_packet_rate_rule(
            &policy_id,
            &rule_id,
            req["min_kpps"].as_i64().map(|v| v as i32),
            req["direction"].as_str(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "minimum_packet_rate_rule": r })),
    ))
}

pub async fn delete_qos_minimum_packet_rate_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    st.db()?.delete_qos_rule("minimum_packet_rate_rules", &policy_id, &rule_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- QoS Packet Rate Limit Rules ---

pub async fn list_qos_packet_rate_limit_rules(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("QoS policy {policy_id}")));
    }
    let list = st.db()?.list_qos_packet_rate_limit_rules(&policy_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "packet_rate_limit_rules": filter_json_list(list, &params) })),
    ))
}

pub async fn get_qos_packet_rate_limit_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("QoS policy {policy_id}")));
    }
    let r = st.db()?.get_qos_packet_rate_limit_rule(&policy_id, &rule_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "packet_rate_limit_rule": r })),
    ))
}

pub async fn create_qos_packet_rate_limit_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("packet_rate_limit_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'packet_rate_limit_rule'"))?;
    let r = st
        .db()?
        .create_qos_packet_rate_limit_rule(
            &policy_id,
            req["max_kpps"].as_i64().unwrap_or(0) as i32,
            req["max_burst_kpps"].as_i64().unwrap_or(0) as i32,
            req["direction"].as_str().unwrap_or("egress"),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "packet_rate_limit_rule": r })),
    ))
}

pub async fn update_qos_packet_rate_limit_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("packet_rate_limit_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'packet_rate_limit_rule'"))?;
    let r = st
        .db()?
        .update_qos_packet_rate_limit_rule(
            &policy_id,
            &rule_id,
            req["max_kpps"].as_i64().map(|v| v as i32),
            req["max_burst_kpps"].as_i64().map(|v| v as i32),
            req["direction"].as_str(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "packet_rate_limit_rule": r })),
    ))
}

pub async fn delete_qos_packet_rate_limit_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    st.db()?.delete_qos_rule("packet_rate_limit_rules", &policy_id, &rule_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- QoS Rule Aliases (qos-rules-alias & qos-pps-minimum-rule-alias) ---

pub async fn get_qos_alias_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let policy_id = st.db()?.find_qos_rule_policy_id("bandwidth_limit_rules", &rule_id).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("BandwidthLimitRule {rule_id}")));
    }
    let r = st.db()?.get_qos_bandwidth_rule(&policy_id, &rule_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "alias_bandwidth_limit_rule": r })),
    ))
}

pub async fn update_qos_alias_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let policy_id = st.db()?.find_qos_rule_policy_id("bandwidth_limit_rules", &rule_id).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("alias_bandwidth_limit_rule")
        .or_else(|| body.get("bandwidth_limit_rule"))
        .ok_or_else(|| ApiError::bad_request("Missing 'alias_bandwidth_limit_rule'"))?;
    let r = st
        .db()?
        .update_qos_bandwidth_rule(
            &policy_id,
            &rule_id,
            req["max_kbps"].as_i64().map(|v| v as i32),
            req["max_burst_kbps"].as_i64().map(|v| v as i32),
            req["direction"].as_str(),
        )
        .await?;
    sync_qos_policy_ports_to_ovn(&st, &policy_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "alias_bandwidth_limit_rule": r })),
    ))
}

pub async fn delete_qos_alias_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let policy_id = st.db()?.find_qos_rule_policy_id("bandwidth_limit_rules", &rule_id).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    st.db()?.delete_qos_rule("bandwidth_limit_rules", &policy_id, &rule_id).await?;
    sync_qos_policy_ports_to_ovn(&st, &policy_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn get_qos_alias_dscp_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let policy_id = st.db()?.find_qos_rule_policy_id("dscp_marking_rules", &rule_id).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("DscpMarkingRule {rule_id}")));
    }
    let r = st.db()?.get_qos_dscp_rule(&policy_id, &rule_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "alias_dscp_marking_rule": r })),
    ))
}

pub async fn update_qos_alias_dscp_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let policy_id = st.db()?.find_qos_rule_policy_id("dscp_marking_rules", &rule_id).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("alias_dscp_marking_rule")
        .or_else(|| body.get("dscp_marking_rule"))
        .ok_or_else(|| ApiError::bad_request("Missing 'alias_dscp_marking_rule'"))?;
    let r = st
        .db()?
        .update_qos_dscp_rule(&policy_id, &rule_id, req["dscp_mark"].as_i64().map(|v| v as i32))
        .await?;
    sync_qos_policy_ports_to_ovn(&st, &policy_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "alias_dscp_marking_rule": r })),
    ))
}

pub async fn delete_qos_alias_dscp_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let policy_id = st.db()?.find_qos_rule_policy_id("dscp_marking_rules", &rule_id).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    st.db()?.delete_qos_rule("dscp_marking_rules", &policy_id, &rule_id).await?;
    sync_qos_policy_ports_to_ovn(&st, &policy_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn get_qos_alias_minimum_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let policy_id = st.db()?.find_qos_rule_policy_id("minimum_bandwidth_rules", &rule_id).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("MinimumBandwidthRule {rule_id}")));
    }
    let r = st.db()?.get_qos_minimum_bandwidth_rule(&policy_id, &rule_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "alias_minimum_bandwidth_rule": r })),
    ))
}

pub async fn update_qos_alias_minimum_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let policy_id = st.db()?.find_qos_rule_policy_id("minimum_bandwidth_rules", &rule_id).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("alias_minimum_bandwidth_rule")
        .or_else(|| body.get("minimum_bandwidth_rule"))
        .ok_or_else(|| ApiError::bad_request("Missing 'alias_minimum_bandwidth_rule'"))?;
    let r = st
        .db()?
        .update_qos_minimum_bandwidth_rule(
            &policy_id,
            &rule_id,
            req["min_kbps"].as_i64().map(|v| v as i32),
            req["direction"].as_str(),
        )
        .await?;
    sync_qos_policy_ports_to_ovn(&st, &policy_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "alias_minimum_bandwidth_rule": r })),
    ))
}

pub async fn delete_qos_alias_minimum_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let policy_id = st.db()?.find_qos_rule_policy_id("minimum_bandwidth_rules", &rule_id).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    st.db()?.delete_qos_rule("minimum_bandwidth_rules", &policy_id, &rule_id).await?;
    sync_qos_policy_ports_to_ovn(&st, &policy_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn get_qos_alias_minimum_packet_rate_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let policy_id = st.db()?.find_qos_rule_policy_id("minimum_packet_rate_rules", &rule_id).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("MinimumPacketRateRule {rule_id}")));
    }
    let r = st.db()?.get_qos_minimum_packet_rate_rule(&policy_id, &rule_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "alias_minimum_packet_rate_rule": r })),
    ))
}

pub async fn update_qos_alias_minimum_packet_rate_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let policy_id = st.db()?.find_qos_rule_policy_id("minimum_packet_rate_rules", &rule_id).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    let req = body
        .get("alias_minimum_packet_rate_rule")
        .or_else(|| body.get("minimum_packet_rate_rule"))
        .ok_or_else(|| ApiError::bad_request("Missing 'alias_minimum_packet_rate_rule'"))?;
    let r = st
        .db()?
        .update_qos_minimum_packet_rate_rule(
            &policy_id,
            &rule_id,
            req["min_kpps"].as_i64().map(|v| v as i32),
            req["direction"].as_str(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "alias_minimum_packet_rate_rule": r })),
    ))
}

pub async fn delete_qos_alias_minimum_packet_rate_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let policy_id = st.db()?.find_qos_rule_policy_id("minimum_packet_rate_rules", &rule_id).await?;
    let pol = st.db()?.get_qos_policy(&policy_id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy"));
    }
    st.db()?.delete_qos_rule("minimum_packet_rate_rules", &policy_id, &rule_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Two-segment QoS Policy Tags (/v2.0/qos/policies/{id}/tags) ---

pub async fn list_qos_policy_tags(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_tag", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("QoS policy {id}")));
    }
    let tags = st.db()?.list_tags(pol.standard_attr_id).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "tags": tags }))))
}

pub async fn replace_qos_policy_tags(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_tag", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to modify QoS policy tags"));
    }
    let tags: Vec<String> = body["tags"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let out = st.db()?.replace_tags(pol.standard_attr_id, &tags).await?;
    Ok((StatusCode::OK, standard_headers(), Json(json!({ "tags": out }))))
}

pub async fn delete_all_qos_policy_tags(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_tag", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete QoS policy tags"));
    }
    st.db()?.remove_all_tags(pol.standard_attr_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn check_qos_policy_tag(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((id, tag)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_tag", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&id).await?;
    if !auth.is_owner(&pol.project_id) && !pol.shared {
        return Err(ApiError::not_found(format!("QoS policy {id}")));
    }
    let tags = st.db()?.list_tags(pol.standard_attr_id).await?;
    if tags.iter().any(|t| t == &tag) {
        Ok((StatusCode::NO_CONTENT, standard_headers()))
    } else {
        Err(ApiError::not_found(format!("Tag {tag}")))
    }
}

pub async fn add_qos_policy_tag(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((id, tag)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_tag", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to add QoS policy tag"));
    }
    st.db()?.add_tag(pol.standard_attr_id, &tag).await?;
    Ok((StatusCode::CREATED, standard_headers()))
}

pub async fn delete_qos_policy_tag(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((id, tag)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_tag", &PolicyTarget::default()).await?;
    let pol = st.db()?.get_qos_policy(&id).await?;
    if !auth.is_owner(&pol.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete QoS policy tag"));
    }
    st.db()?.remove_tag(pol.standard_attr_id, &tag).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Trunks ---

pub async fn list_trunks(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_trunk", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_trunks()
        .await?
        .into_iter()
        .filter(|t| auth.is_owner(&t.project_id))
        .map(|t| trunk_json(&t))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "trunks": filter_json_list(list, &params) })),
    ))
}

pub async fn get_trunk(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_trunk", &PolicyTarget::default()).await?;
    let t = st.db()?.get_trunk(&id).await?;
    if !auth.is_owner(&t.project_id) {
        return Err(ApiError::not_found(format!("Trunk {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "trunk": trunk_json(&t) })),
    ))
}

pub async fn create_trunk(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_trunk", &PolicyTarget::default()).await?;
    let req = body
        .get("trunk")
        .ok_or_else(|| ApiError::bad_request("Missing 'trunk' body"))?;
    let port_id = req["port_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing trunk.port_id"))?;
    let parent_port = st.db()?.get_port(port_id).await?;
    if !auth.is_owner(&parent_port.project_id) {
        return Err(ApiError::forbidden("Not allowed to use parent port owned by another project"));
    }
    let sub_ports = parse_subports(req.get("sub_ports"));
    for sp in &sub_ports {
        if sp.port_id == port_id {
            return Err(ApiError::bad_request("Subport cannot be the same as the trunk parent port."));
        }
        let p = st.db()?.get_port(&sp.port_id).await?;
        if !auth.is_owner(&p.project_id) {
            return Err(ApiError::forbidden("Not allowed to attach subport owned by another project"));
        }
    }
    if st.ml2.is_ovn_enabled() {
        validate_trunk_subports_for_ovn(&sub_ports)?;
    }
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    let t = st
        .db()?
        .create_trunk(
            pid,
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            port_id,
            req["admin_state_up"].as_bool().unwrap_or(true),
            &sub_ports,
        )
        .await?;
    if st.ml2.is_ovn_enabled() && !t.sub_ports.is_empty() {
        let specs = to_ovn_subport_specs(&t.sub_ports);
        if let Err(e) = st.ovn.sync_trunk_subports_attach(&t.port_id, &specs).await {
            error!(trunk_id = %t.id, error = %e, "OVN sync_trunk_subports_attach failed; rolling back trunk");
            let _ = st.db()?.delete_trunk(&t.id).await;
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "trunk": trunk_json(&t) })),
    ))
}

pub async fn update_trunk(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_trunk", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_trunk(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update trunk"));
    }
    let req = body
        .get("trunk")
        .ok_or_else(|| ApiError::bad_request("Missing 'trunk' body"))?;
    let t = st
        .db()?
        .update_trunk(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["admin_state_up"].as_bool(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "trunk": trunk_json(&t) })),
    ))
}

pub async fn add_subports(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_trunk", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_trunk(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update trunk"));
    }
    let sps = parse_subports(body.get("sub_ports"));
    for sp in &sps {
        if sp.port_id == existing.port_id {
            return Err(ApiError::bad_request("Subport cannot be the same as the trunk parent port."));
        }
        let p = st.db()?.get_port(&sp.port_id).await?;
        if !auth.is_owner(&p.project_id) {
            return Err(ApiError::forbidden("Not allowed to attach subport owned by another project"));
        }
    }
    if st.ml2.is_ovn_enabled() {
        validate_trunk_subports_for_ovn(&sps)?;
    }
    let t = st.db()?.mutate_trunk_subports(&id, &sps, true).await?;
    if st.ml2.is_ovn_enabled() && !sps.is_empty() {
        let specs = to_ovn_subport_specs(&sps);
        if let Err(e) = st.ovn.sync_trunk_subports_attach(&t.port_id, &specs).await {
            error!(trunk_id = %id, error = %e, "OVN sync_trunk_subports_attach failed; rolling back subports");
            let _ = st.db()?.mutate_trunk_subports(&id, &sps, false).await;
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "id": t.id, "sub_ports": t.sub_ports })),
    ))
}

pub async fn remove_subports(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_trunk", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_trunk(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update trunk"));
    }
    let sps = parse_subports(body.get("sub_ports"));
    // 1:1 with `neutron/services/trunk/plugin.py`: removing a nonexistent subport returns 404.
    for sp in &sps {
        if !existing.sub_ports.iter().any(|cur| cur.port_id == sp.port_id) {
            return Err(ApiError::not_found(format!(
                "SubPort {} could not be found on trunk {id}.",
                sp.port_id
            )));
        }
    }
    let t = st.db()?.mutate_trunk_subports(&id, &sps, false).await?;
    if st.ml2.is_ovn_enabled() && !sps.is_empty() {
        let specs = to_ovn_subport_specs(&sps);
        if let Err(e) = st.ovn.sync_trunk_subports_detach(&specs).await {
            error!(trunk_id = %id, error = %e, "OVN sync_trunk_subports_detach failed");
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "id": t.id, "sub_ports": t.sub_ports })),
    ))
}

fn validate_trunk_subports_for_ovn(sub_ports: &[SubPortRecord]) -> Result<(), ApiError> {
    for sp in sub_ports {
        if !sp.segmentation_type.eq_ignore_ascii_case("vlan") {
            return Err(ApiError::bad_request(format!(
                "Unsupported trunk segmentation_type '{}' for OVN (expected 'vlan').",
                sp.segmentation_type
            )));
        }
        if !(1..=4094).contains(&sp.segmentation_id) {
            return Err(ApiError::bad_request(format!(
                "Invalid trunk VLAN segmentation_id {} (must be in 1..=4094).",
                sp.segmentation_id
            )));
        }
    }
    Ok(())
}

pub async fn get_subports(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_trunk", &PolicyTarget::default()).await?;
    let t = st.db()?.get_trunk(&id).await?;
    if !auth.is_owner(&t.project_id) {
        return Err(ApiError::not_found(format!("Trunk {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "sub_ports": t.sub_ports })),
    ))
}

pub async fn delete_trunk(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_trunk", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_trunk(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete trunk"));
    }
    if st.ml2.is_ovn_enabled() && !existing.sub_ports.is_empty() {
        let specs = to_ovn_subport_specs(&existing.sub_ports);
        if let Err(e) = st.ovn.sync_trunk_subports_detach(&specs).await {
            error!(trunk_id = %id, error = %e, "OVN sync_trunk_subports_detach failed during trunk delete");
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }
    st.db()?.delete_trunk(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

fn to_ovn_subport_specs(sub_ports: &[SubPortRecord]) -> Vec<OvnSubPortSpec> {
    sub_ports
        .iter()
        .map(|sp| OvnSubPortSpec {
            port_id: sp.port_id.clone(),
            segmentation_type: sp.segmentation_type.clone(),
            segmentation_id: sp.segmentation_id,
        })
        .collect()
}

fn parse_subports(val: Option<&Value>) -> Vec<SubPortRecord> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| {
                    Some(SubPortRecord {
                        port_id: x["port_id"].as_str()?.to_string(),
                        segmentation_type: x["segmentation_type"].as_str().unwrap_or("vlan").to_string(),
                        segmentation_id: x["segmentation_id"].as_i64().unwrap_or(0) as i32,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}
