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
use neutron_db::SubPortRecord;
use neutron_policy::PolicyTarget;
use serde_json::{Value, json};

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
    let auth = authenticate_and_enforce(&st, &headers, "update_trunk", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_trunk(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update trunk"));
    }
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
