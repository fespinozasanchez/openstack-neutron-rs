use crate::{
    authz::{authenticate_and_enforce, standard_headers},
    error::ApiError,
    state::SharedState,
    views::{address_group_json, filter_json_list, sg_json, sg_rule_json},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use neutron_ovn::OvnSgRuleSpec;
use neutron_policy::PolicyTarget;
use serde_json::{Value, json};
use tracing::error;

pub(crate) async fn ensure_project_default_sg_synced(st: &SharedState, project_id: &str) {
    if project_id.is_empty() {
        return;
    }
    let Ok(db) = st.db() else {
        return;
    };
    if let Ok((def_sg, created)) = db.ensure_default_security_group_with_flag(project_id).await
        && created
        && st.ml2.is_ovn_enabled()
    {
        if let Err(e) = st.ovn.sync_sg_create(&def_sg.id, &def_sg.name).await {
            error!(sg_id = %def_sg.id, error = %e, "OVN sync_sg_create for default SG failed");
        } else {
            for r in &def_sg.rules {
                if let Err(e) = st
                    .ovn
                    .sync_sg_rule_create(&OvnSgRuleSpec {
                        rule_id: r.id.clone(),
                        sg_id: r.security_group_id.clone(),
                        direction: r.direction.clone(),
                        ethertype: r.ethertype.clone(),
                        protocol: r.protocol.clone(),
                        port_range_min: r.port_range_min,
                        port_range_max: r.port_range_max,
                        remote_ip_prefix: r.remote_ip_prefix.clone(),
                        remote_group_id: r.remote_group_id.clone(),
                        remote_address_group_id: r.remote_address_group_id.clone(),
                        stateful: def_sg.stateful,
                    })
                    .await
                {
                    error!(sg_id = %def_sg.id, rule_id = %r.id, error = %e, "OVN sync_sg_rule_create for default SG failed");
                }
            }
            st.metrics.inc_ovn();
        }
    }
}

pub async fn list_security_groups(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_security_group", &PolicyTarget::default()).await?;
    let pid = auth.identity.project_id.as_deref();
    // 1:1 with `neutron/db/securitygroups_db.py:175-189` (`get_security_groups` -> `_ensure_default_security_group`).
    let filter_pid = params
        .iter()
        .find(|(k, v)| (k == "project_id" || k == "tenant_id") && !v.is_empty())
        .map(|(_, v)| v.as_str())
        .filter(|target| auth.is_admin || Some(*target) == pid);
    if let Some(target_pid) = filter_pid.or(pid) {
        ensure_project_default_sg_synced(&st, target_pid).await;
    }
    let db = st.db()?;
    let shared_for_project = if let Some(p) = pid {
        db.list_rbac_shared_sg_ids_for_project(p).await?
    } else {
        std::collections::HashSet::new()
    };
    let sgs: Vec<Value> = db
        .list_security_groups()
        .await?
        .into_iter()
        .filter(|g| {
            auth.is_admin
                || g.shared
                || shared_for_project.contains(&g.id)
                || Some(g.project_id.as_str()) == pid
        })
        .map(|mut g| {
            if !auth.is_admin && shared_for_project.contains(&g.id) {
                g.shared = true;
            }
            sg_json(&g)
        })
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "security_groups": filter_json_list(sgs, &params) })),
    ))
}

pub async fn get_security_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_security_group", &PolicyTarget::default()).await?;
    let db = st.db()?;
    let mut g = db.get_security_group(&id).await?;
    let shared_for_project = if let Some(p) = auth.identity.project_id.as_deref() {
        db.list_rbac_shared_sg_ids_for_project(p).await?
    } else {
        std::collections::HashSet::new()
    };
    let is_shared = g.shared || shared_for_project.contains(&g.id);
    if !auth.is_owner(&g.project_id) && !is_shared {
        return Err(ApiError::not_found(format!("SecurityGroup {id}")));
    }
    if !auth.is_admin && is_shared {
        g.shared = true;
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "security_group": sg_json(&g) })),
    ))
}

pub async fn create_security_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_security_group", &PolicyTarget::default()).await?;
    let req = body
        .get("security_group")
        .ok_or_else(|| ApiError::bad_request("Missing 'security_group' body"))?;
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    let sg_name = req["name"].as_str().unwrap_or("");
    if sg_name.eq_ignore_ascii_case("default") {
        return Err(ApiError::conflict(
            "Security group with name 'default' cannot be created manually.",
        ));
    }
    // 1:1 with `neutron/db/securitygroups_db.py:116`: ensure default SG exists before creating non-default SG.
    ensure_project_default_sg_synced(&st, pid).await;
    let g = st
        .db()?
        .create_security_group(
            pid,
            sg_name,
            req["description"].as_str().unwrap_or(""),
            req["stateful"].as_bool().unwrap_or(true),
        )
        .await?;
    if st.ml2.is_ovn_enabled() {
        if let Err(e) = st.ovn.sync_sg_create(&g.id, &g.name).await {
            error!(sg_id = %g.id, error = %e, "OVN sync_sg_create failed; rolling back DB record");
            if let Err(rb_err) = st.db()?.delete_security_group(&g.id).await {
                error!(sg_id = %g.id, error = %rb_err, "Rollback delete_security_group failed");
            }
            return Err(ApiError::from(e));
        }
        // Sync default egress rules created in MariaDB to OVN NB (1:1 with ML2/OVN `create_security_group`).
        for r in &g.rules {
            if let Err(e) = st
                .ovn
                .sync_sg_rule_create(&neutron_ovn::OvnSgRuleSpec {
                    rule_id: r.id.clone(),
                    sg_id: r.security_group_id.clone(),
                    direction: r.direction.clone(),
                    ethertype: r.ethertype.clone(),
                    protocol: r.protocol.clone(),
                    port_range_min: r.port_range_min,
                    port_range_max: r.port_range_max,
                    remote_ip_prefix: r.remote_ip_prefix.clone(),
                    remote_group_id: r.remote_group_id.clone(),
                    remote_address_group_id: r.remote_address_group_id.clone(),
                    stateful: g.stateful,
                })
                .await
            {
                error!(sg_id = %g.id, rule_id = %r.id, error = %e, "OVN sync_sg_rule_create for default rule failed");
            }
        }
        st.metrics.inc_ovn();
    }
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "security_group": sg_json(&g) })),
    ))
}

pub async fn update_security_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_security_group", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_security_group(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update security group"));
    }
    let req = body
        .get("security_group")
        .ok_or_else(|| ApiError::bad_request("Missing 'security_group' body"))?;
    let g = st
        .db()?
        .update_security_group(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["stateful"].as_bool(),
        )
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "security_group": sg_json(&g) })),
    ))
}

pub async fn delete_security_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_security_group", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_security_group(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete security group"));
    }
    let deleted_remote_rules = st.db()?.delete_security_group(&id).await?;
    if st.ml2.is_ovn_enabled() {
        for (rule_id, rule_sg_id) in deleted_remote_rules {
            if let Err(e) = st.ovn.sync_sg_rule_delete(&rule_id, &rule_sg_id).await {
                error!(sg_id = %id, rule_id = %rule_id, error = %e, "OVN sync_sg_rule_delete failed");
            }
        }
        if let Err(e) = st.ovn.sync_sg_delete(&id).await {
            error!(sg_id = %id, error = %e, "OVN sync_sg_delete failed");
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_security_group_rules(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_security_group_rule", &PolicyTarget::default()).await?;
    let pid = auth.identity.project_id.as_deref();
    // 1:1 with `neutron/db/securitygroups_db.py:1054-1066` (`get_security_group_rules` -> `_ensure_default_security_group`).
    let filter_pid = params
        .iter()
        .find(|(k, v)| (k == "project_id" || k == "tenant_id") && !v.is_empty())
        .map(|(_, v)| v.as_str())
        .filter(|target| auth.is_admin || Some(*target) == pid);
    if let Some(target_pid) = filter_pid.or(pid) {
        ensure_project_default_sg_synced(&st, target_pid).await;
    }
    let rules: Vec<Value> = st
        .db()?
        .list_security_group_rules()
        .await?
        .into_iter()
        .filter(|r| auth.is_admin || Some(r.project_id.as_str()) == pid)
        .map(|r| sg_rule_json(&r))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "security_group_rules": filter_json_list(rules, &params) })),
    ))
}

pub async fn get_security_group_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_security_group_rule", &PolicyTarget::default()).await?;
    let r = st
        .db()?
        .list_security_group_rules()
        .await?
        .into_iter()
        .find(|x| x.id == id)
        .ok_or_else(|| ApiError::not_found(format!("SecurityGroupRule {id}")))?;
    if !auth.is_owner(&r.project_id) {
        return Err(ApiError::not_found(format!("SecurityGroupRule {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "security_group_rule": sg_rule_json(&r) })),
    ))
}

fn parse_protocol_field(v: &Value) -> Result<Option<String>, ApiError> {
    // 1:1 with `neutron/db/securitygroups_db.py:460-463` + `validate_protocol`:
    // accept string names/numbers OR JSON integer protocol numbers (0..=255).
    match v {
        Value::Null => Ok(None),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else if let Ok(num) = trimmed.parse::<i64>() {
                if (0..=255).contains(&num) {
                    Ok(Some(num.to_string()))
                } else {
                    Err(ApiError::bad_request(format!(
                        "Security group rule protocol '{trimmed}' must be between 0 and 255."
                    )))
                }
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        Value::Number(n) => {
            if let Some(num) = n.as_i64() {
                if (0..=255).contains(&num) {
                    Ok(Some(num.to_string()))
                } else {
                    Err(ApiError::bad_request(format!(
                        "Security group rule protocol {num} must be between 0 and 255."
                    )))
                }
            } else {
                Err(ApiError::bad_request(format!(
                    "Invalid security group rule protocol: {n}."
                )))
            }
        }
        other => Err(ApiError::bad_request(format!(
            "Invalid security group rule protocol type: {other}."
        ))),
    }
}

pub async fn create_security_group_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_security_group_rule", &PolicyTarget::default()).await?;
    let req = body
        .get("security_group_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'security_group_rule' body"))?;
    let sg_id = req["security_group_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing security_group_id"))?;
    let direction = req["direction"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing direction"))?;
    let ethertype = req["ethertype"].as_str().unwrap_or("IPv4");
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);

    let sg = st.db()?.get_security_group(sg_id).await?;
    if !auth.is_owner(&sg.project_id) {
        return Err(ApiError::forbidden("Not allowed to add rule to security group"));
    }
    let protocol_owned = parse_protocol_field(&req["protocol"])?;
    let protocol = protocol_owned.as_deref();
    let port_min = req["port_range_min"].as_i64().map(|v| v as i32);
    let port_max = req["port_range_max"].as_i64().map(|v| v as i32);
    // 1:1 with `securitygroups_db.py:_validate_port_range`.
    if let (Some(pmin), Some(pmax)) = (port_min, port_max) {
        if pmin > pmax {
            return Err(ApiError::bad_request(format!(
                "Invalid port range: port_range_min ({pmin}) must be <= port_range_max ({pmax})."
            )));
        }
    }
    if let Some(proto) = protocol.map(str::to_ascii_lowercase)
        && matches!(proto.as_str(), "tcp" | "udp" | "sctp" | "6" | "17" | "132")
    {
        for p in [port_min, port_max].into_iter().flatten() {
            if !(0..=65535).contains(&p) {
                return Err(ApiError::bad_request(format!(
                    "Invalid port number {p} for protocol {proto} (must be 0..=65535)."
                )));
            }
        }
    }
    let remote_ip = req["remote_ip_prefix"].as_str().filter(|s| !s.is_empty());
    let remote_sg = req["remote_group_id"].as_str().filter(|s| !s.is_empty());
    let remote_ag = req["remote_address_group_id"].as_str().filter(|s| !s.is_empty());
    // 1:1 with `securitygroups_db.py:_validate_security_group_rule`: mutual exclusion + CIDR/ethertype match.
    let remote_count = usize::from(remote_ip.is_some())
        + usize::from(remote_sg.is_some())
        + usize::from(remote_ag.is_some());
    if remote_count > 1 {
        return Err(ApiError::bad_request(
            "Only one of remote_ip_prefix, remote_group_id, or remote_address_group_id may be specified.",
        ));
    }
    if let Some(prefix) = remote_ip {
        let net: ipnet::IpNet = prefix.parse().map_err(|_| {
            ApiError::bad_request(format!("Invalid remote_ip_prefix CIDR '{prefix}'."))
        })?;
        let is_v4 = matches!(net, ipnet::IpNet::V4(_));
        if (ethertype.eq_ignore_ascii_case("IPv4") && !is_v4)
            || (ethertype.eq_ignore_ascii_case("IPv6") && is_v4)
        {
            return Err(ApiError::bad_request(format!(
                "Invalid input for operation: IP version of remote_ip_prefix '{prefix}' does not match ethertype '{ethertype}'."
            )));
        }
    }
    // 1:1 with `securitygroups_db.py:_check_for_duplicate_rules`: reject exact duplicate (including NULLs).
    let existing_rules = st.db()?.list_security_group_rules().await?;
    let dup = existing_rules.iter().any(|x| {
        x.security_group_id == sg_id
            && x.direction.eq_ignore_ascii_case(direction)
            && x.ethertype.eq_ignore_ascii_case(ethertype)
            && x.protocol.as_deref().map(str::to_ascii_lowercase)
                == protocol.map(str::to_ascii_lowercase)
            && x.port_range_min == port_min
            && x.port_range_max == port_max
            && x.remote_ip_prefix.as_deref() == remote_ip
            && x.remote_group_id.as_deref() == remote_sg
            && x.remote_address_group_id.as_deref() == remote_ag
    });
    if dup {
        return Err(ApiError::conflict(format!(
            "Security group rule already exists on {sg_id}."
        )));
    }
    let r = st
        .db()?
        .create_security_group_rule(
            pid,
            sg_id,
            direction,
            ethertype,
            protocol,
            port_min,
            port_max,
            remote_ip,
            remote_sg,
            remote_ag,
            req["description"].as_str().unwrap_or(""),
        )
        .await?;

    if st.ml2.is_ovn_enabled() {
        if let Err(e) = st
            .ovn
            .sync_sg_rule_create(&OvnSgRuleSpec {
                rule_id: r.id.clone(),
                sg_id: r.security_group_id.clone(),
                direction: r.direction.clone(),
                ethertype: r.ethertype.clone(),
                protocol: r.protocol.clone(),
                port_range_min: r.port_range_min,
                port_range_max: r.port_range_max,
                remote_ip_prefix: r.remote_ip_prefix.clone(),
                remote_group_id: r.remote_group_id.clone(),
                remote_address_group_id: r.remote_address_group_id.clone(),
                stateful: sg.stateful,
            })
            .await
        {
            error!(rule_id = %r.id, sg_id = %r.security_group_id, error = %e, "OVN sync_sg_rule_create failed; rolling back DB record");
            let _ = st.db()?.delete_security_group_rule(&r.id).await;
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }

    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "security_group_rule": sg_rule_json(&r) })),
    ))
}

pub async fn delete_security_group_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_security_group_rule", &PolicyTarget::default()).await?;
    let existing = st
        .db()?
        .list_security_group_rules()
        .await?
        .into_iter()
        .find(|x| x.id == id)
        .ok_or_else(|| ApiError::not_found(format!("SecurityGroupRule {id}")))?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete security group rule"));
    }
    let deleted = st.db()?.delete_security_group_rule(&id).await?;
    if st.ml2.is_ovn_enabled() {
        if let Err(e) = st.ovn.sync_sg_rule_delete(&deleted.id, &deleted.security_group_id).await {
            error!(rule_id = %deleted.id, sg_id = %deleted.security_group_id, error = %e, "OVN sync_sg_rule_delete failed");
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Address Groups ---

pub async fn list_address_groups(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_address_group", &PolicyTarget::default()).await?;
    let list: Vec<Value> = st
        .db()?
        .list_address_groups()
        .await?
        .into_iter()
        .filter(|g| auth.is_owner(&g.project_id))
        .map(|g| address_group_json(&g))
        .collect();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "address_groups": filter_json_list(list, &params) })),
    ))
}

pub async fn get_address_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_address_group", &PolicyTarget::default()).await?;
    let g = st.db()?.get_address_group(&id).await?;
    if !auth.is_owner(&g.project_id) {
        return Err(ApiError::not_found(format!("AddressGroup {id}")));
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "address_group": address_group_json(&g) })),
    ))
}

pub async fn create_address_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_address_group", &PolicyTarget::default()).await?;
    let req = body
        .get("address_group")
        .ok_or_else(|| ApiError::bad_request("Missing 'address_group' body"))?;
    let addrs: Vec<String> = req["addresses"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    let g = st
        .db()?
        .create_address_group(
            pid,
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            &addrs,
        )
        .await?;
    if st.ml2.is_ovn_enabled() {
        if let Err(e) = st.ovn.sync_address_group_upsert(&g.id, &g.addresses).await {
            error!(group_id = %g.id, error = %e, "OVN sync_address_group_upsert failed; rolling back");
            let _ = st.db()?.delete_address_group(&g.id).await;
            return Err(ApiError::from(e));
        }
    }
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "address_group": address_group_json(&g) })),
    ))
}

pub async fn update_address_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_address_group", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_address_group(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update address group"));
    }
    let req = body
        .get("address_group")
        .ok_or_else(|| ApiError::bad_request("Missing 'address_group' body"))?;
    let g = st
        .db()?
        .update_address_group(&id, req["name"].as_str(), req["description"].as_str())
        .await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "address_group": address_group_json(&g) })),
    ))
}

pub async fn add_address_group_addresses(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_address_group", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_address_group(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update address group"));
    }
    let addrs: Vec<String> = body["addresses"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let g = st.db()?.mutate_address_group_addresses(&id, &addrs, true).await?;
    if st.ml2.is_ovn_enabled() {
        if let Err(e) = st.ovn.sync_address_group_upsert(&g.id, &g.addresses).await {
            error!(group_id = %g.id, error = %e, "OVN sync_address_group_upsert failed on add_addresses");
            return Err(ApiError::from(e));
        }
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "address_group": address_group_json(&g) })),
    ))
}

pub async fn remove_address_group_addresses(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_address_group", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_address_group(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to update address group"));
    }
    let addrs: Vec<String> = body["addresses"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let g = st.db()?.mutate_address_group_addresses(&id, &addrs, false).await?;
    if st.ml2.is_ovn_enabled() {
        if let Err(e) = st.ovn.sync_address_group_upsert(&g.id, &g.addresses).await {
            error!(group_id = %g.id, error = %e, "OVN sync_address_group_upsert failed on remove_addresses");
            return Err(ApiError::from(e));
        }
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "address_group": address_group_json(&g) })),
    ))
}

pub async fn delete_address_group(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_address_group", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_address_group(&id).await?;
    if !auth.is_owner(&existing.project_id) {
        return Err(ApiError::forbidden("Not allowed to delete address group"));
    }
    st.db()?.delete_address_group(&id).await?;
    if st.ml2.is_ovn_enabled() {
        if let Err(e) = st.ovn.sync_address_group_delete(&id).await {
            error!(group_id = %id, error = %e, "OVN sync_address_group_delete failed");
            return Err(ApiError::from(e));
        }
    }
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

// --- Default Security Group Rules ---

pub async fn list_default_security_group_rules(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_default_security_group_rule", &PolicyTarget::default()).await?;
    let list = st.db()?.list_default_security_group_rules().await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "default_security_group_rules": filter_json_list(list, &params) })),
    ))
}

pub async fn get_default_security_group_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_default_security_group_rule", &PolicyTarget::default()).await?;
    let item = st.db()?.get_default_security_group_rule(&id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "default_security_group_rule": item })),
    ))
}

pub async fn create_default_security_group_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "create_default_security_group_rule", &PolicyTarget::default()).await?;
    let req = body
        .get("default_security_group_rule")
        .ok_or_else(|| ApiError::bad_request("Missing 'default_security_group_rule' body"))?;
    let direction = req["direction"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing direction"))?;
    let ethertype = req["ethertype"].as_str().unwrap_or("IPv4");
    let protocol_owned = parse_protocol_field(&req["protocol"])?;
    let item = st
        .db()?
        .create_default_security_group_rule(
            direction,
            ethertype,
            protocol_owned.as_deref(),
            req["port_range_min"].as_i64().map(|v| v as i32),
            req["port_range_max"].as_i64().map(|v| v as i32),
            req["remote_ip_prefix"].as_str(),
            req["remote_group_id"].as_str(),
            req["remote_address_group_id"].as_str(),
            req["used_in_default_sg"].as_bool().unwrap_or(true),
            req["used_in_non_default_sg"].as_bool().unwrap_or(false),
            req["description"].as_str().unwrap_or(""),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "default_security_group_rule": item })),
    ))
}

pub async fn delete_default_security_group_rule(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_default_security_group_rule", &PolicyTarget::default()).await?;
    st.db()?.delete_default_security_group_rule(&id).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}
