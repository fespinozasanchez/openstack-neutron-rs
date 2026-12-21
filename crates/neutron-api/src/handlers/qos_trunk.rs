use crate::{
    authz::{authenticate_and_enforce, standard_headers},
    error::ApiError,
    state::SharedState,
    views::{qos_policy_json, trunk_json},
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use neutron_db::SubPortRecord;
use neutron_policy::PolicyTarget;
use serde_json::{Value, json};

pub async fn list_qos_policies(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_qos_policies()
        .await?
        .into_iter()
        .map(|q| qos_policy_json(&q))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "policies": list })),
    ))
}

pub async fn get_qos_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_policy", &PolicyTarget::default()).await?;
    let q = st
        .db()?
        .list_qos_policies()
        .await?
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| ApiError::not_found(format!("QoS policy {id}")))?;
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
    let q = st
        .db()?
        .create_qos_policy(
            auth.project_id()?,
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

pub async fn delete_qos_policy(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_qos_policy", &PolicyTarget::default()).await?;
    st.db()?.delete_qos_policy(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_qos_rule_types(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_rule_type", &PolicyTarget::default()).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({
            "rule_types": [
                { "type": "bandwidth_limit", "drivers": [{ "name": "ovn", "supported_parameters": [] }] },
                { "type": "dscp_marking", "drivers": [{ "name": "ovn", "supported_parameters": [] }] },
                { "type": "minimum_bandwidth", "drivers": [{ "name": "ovn", "supported_parameters": [] }] },
                { "type": "minimum_packet_rate", "drivers": [{ "name": "ovn", "supported_parameters": [] }] },
                { "type": "packet_rate_limit", "drivers": [{ "name": "ovn", "supported_parameters": [] }] }
            ]
        })),
    ))
}

pub async fn create_qos_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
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
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "bandwidth_limit_rule": r })),
    ))
}

pub async fn delete_qos_bandwidth_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    st.db()?.delete_qos_rule("bandwidth_limit_rules", &policy_id, &rule_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn create_qos_dscp_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    let req = body
        .get("dscp_marking_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'dscp_marking_rule'"))?;
    let r = st
        .db()?
        .create_qos_dscp_rule(&policy_id, req["dscp_mark"].as_i64().unwrap_or(0) as i32)
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "dscp_marking_rule": r })),
    ))
}

pub async fn delete_qos_dscp_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((policy_id, rule_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "update_qos_policy", &PolicyTarget::default()).await?;
    st.db()?.delete_qos_rule("dscp_marking_rules", &policy_id, &rule_id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Trunks ---

pub async fn list_trunks(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_trunk", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_trunks()
        .await?
        .into_iter()
        .map(|t| trunk_json(&t))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "trunks": list })),
    ))
}

pub async fn get_trunk(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_trunk", &PolicyTarget::default()).await?;
    let t = st
        .db()?
        .list_trunks()
        .await?
        .into_iter()
        .find(|x| x.id == id)
        .ok_or_else(|| ApiError::not_found(format!("Trunk {id}")))?;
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
    let sub_ports = parse_subports(req.get("sub_ports"));
    let t = st
        .db()?
        .create_trunk(
            auth.project_id()?,
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            port_id,
            req["admin_state_up"].as_bool().unwrap_or(true),
            &sub_ports,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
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
    let _ = authenticate_and_enforce(&st, &headers, "update_trunk", &PolicyTarget::default()).await?;
    let sps = parse_subports(body.get("sub_ports"));
    let t = st.db()?.mutate_trunk_subports(&id, &sps, true).await?;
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
    let _ = authenticate_and_enforce(&st, &headers, "update_trunk", &PolicyTarget::default()).await?;
    let sps = parse_subports(body.get("sub_ports"));
    let t = st.db()?.mutate_trunk_subports(&id, &sps, false).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "id": t.id, "sub_ports": t.sub_ports })),
    ))
}

pub async fn get_subports(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_trunk", &PolicyTarget::default()).await?;
    let t = st
        .db()?
        .list_trunks()
        .await?
        .into_iter()
        .find(|x| x.id == id)
        .ok_or_else(|| ApiError::not_found(format!("Trunk {id}")))?;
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
    let _ = authenticate_and_enforce(&st, &headers, "delete_trunk", &PolicyTarget::default()).await?;
    st.db()?.delete_trunk(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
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
