use crate::{
    authz::{authenticate_and_enforce, standard_headers},
    error::ApiError,
    state::SharedState,
    views::{filter_json_list, port_json, port_json_with_trunk_details},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use neutron_db::{AllowedAddressPair, PortRecord, SubnetRecord};
use neutron_ovn::OvnPortSpec;
use neutron_policy::PolicyTarget;
use serde_json::{Value, json};
use std::collections::HashMap;
use tracing::error;

pub(crate) async fn build_ovn_port_spec(st: &SharedState, p: &PortRecord) -> OvnPortSpec {
    let mut subnets_cache: HashMap<String, Option<SubnetRecord>> = HashMap::new();
    let mut cidrs = Vec::with_capacity(p.fixed_ips.len());
    let mut dhcp_subnet_ids = Vec::with_capacity(p.fixed_ips.len());

    if let Ok(db) = st.db() {
        for f in &p.fixed_ips {
            let subnet = if let Some(cached) = subnets_cache.get(&f.subnet_id) {
                cached.as_ref()
            } else {
                let fetched = db.get_subnet(&f.subnet_id).await.ok();
                subnets_cache.insert(f.subnet_id.clone(), fetched);
                subnets_cache.get(&f.subnet_id).and_then(|v| v.as_ref())
            };

            if let Some(sub) = subnet {
                if let Some((_, prefix)) = sub.cidr.split_once('/') {
                    cidrs.push(format!("{}/{}", f.ip_address, prefix));
                }
                if sub.enable_dhcp && !dhcp_subnet_ids.contains(&f.subnet_id) {
                    dhcp_subnet_ids.push(f.subnet_id.clone());
                }
            } else {
                let default_prefix = if f.ip_address.contains(':') { "128" } else { "32" };
                cidrs.push(format!("{}/{}", f.ip_address, default_prefix));
                if !dhcp_subnet_ids.contains(&f.subnet_id) {
                    dhcp_subnet_ids.push(f.subnet_id.clone());
                }
            }
        }
    }

    let (parent_port_id, vlan_tag) = if let Ok(db) = st.db() {
        match db.get_subport_parent(&p.id).await {
            Ok(Some((parent_id, tag))) => (Some(parent_id), Some(tag)),
            Ok(None) => (None, None),
            Err(e) => {
                error!(port_id = %p.id, error = %e, "Failed querying trunk subport parent");
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    OvnPortSpec {
        port_id: p.id.clone(),
        network_id: p.network_id.clone(),
        mac_address: p.mac_address.clone(),
        ip_addresses: p.fixed_ips.iter().map(|f| f.ip_address.clone()).collect(),
        subnet_ids: dhcp_subnet_ids,
        cidrs,
        project_id: p.project_id.clone(),
        revision_number: p.revision_number,
        port_security_enabled: p.port_security_enabled,
        allowed_address_pairs: p
            .allowed_address_pairs
            .iter()
            .map(|a| {
                let mac = if a.mac_address.trim().is_empty() {
                    None
                } else {
                    Some(a.mac_address.clone())
                };
                (a.ip_address.clone(), mac)
            })
            .collect(),
        host_id: if p.binding_host_id.is_empty() {
            None
        } else {
            Some(p.binding_host_id.clone())
        },
        device_owner: p.device_owner.clone(),
        device_id: p.device_id.clone(),
        security_group_ids: p.security_groups.clone(),
        parent_port_id,
        vlan_tag,
        admin_state_up: p.admin_state_up,
    }
}

pub async fn list_ports(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_port", &PolicyTarget::default()).await?;
    let pid = auth.identity.project_id.as_deref();
    let up_map = st.ovn.list_sb_port_up_map().await.unwrap_or_default();
    let db = st.db()?;
    let raw_ports = db.list_ports().await?;
    let mac_by_port: HashMap<&str, &str> = raw_ports
        .iter()
        .map(|p| (p.id.as_str(), p.mac_address.as_str()))
        .collect();
    // 1:1 with `neutron/services/trunk/plugin.py:_extend_port_trunk_details` / `_bulk`.
    let mut trunk_details_by_port: HashMap<String, Value> = HashMap::new();
    if let Ok(trunks) = db.list_trunks().await {
        for t in trunks {
            let sub_ports: Vec<Value> = t
                .sub_ports
                .iter()
                .map(|sp| {
                    let mut entry = json!({
                        "port_id": sp.port_id,
                        "segmentation_type": sp.segmentation_type,
                        "segmentation_id": sp.segmentation_id,
                    });
                    if let Some(mac) = mac_by_port.get(sp.port_id.as_str())
                        && let Some(m) = entry.as_object_mut()
                    {
                        m.insert("mac_address".to_owned(), Value::String((*mac).to_owned()));
                    }
                    entry
                })
                .collect();
            trunk_details_by_port.insert(
                t.port_id,
                json!({
                    "trunk_id": t.id,
                    "sub_ports": sub_ports,
                }),
            );
        }
    }
    let ports: Vec<Value> = raw_ports
        .into_iter()
        .filter(|p| auth.is_admin || Some(p.project_id.as_str()) == pid)
        .map(|p| {
            let live = up_map.get(&p.id).copied();
            let td = trunk_details_by_port.remove(&p.id);
            port_json_with_trunk_details(&p, live, td)
        })
        .collect();
    let filtered = filter_json_list(ports, &params);
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "ports": filtered })),
    ))
}

pub async fn get_port(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_port", &PolicyTarget::default()).await?;
    let db = st.db()?;
    let p = db.get_port(&id).await?;
    if !auth.is_admin && Some(p.project_id.as_str()) != auth.identity.project_id.as_deref() {
        return Err(ApiError::not_found(format!("Port {id}")));
    }
    let mut trunk_details = None;
    if let Ok(trunks) = db.list_trunks().await
        && let Some(t) = trunks.into_iter().find(|t| t.port_id == p.id)
    {
        let mut sub_ports = Vec::with_capacity(t.sub_ports.len());
        for sp in t.sub_ports {
            let mut entry = json!({
                "port_id": sp.port_id,
                "segmentation_type": sp.segmentation_type,
                "segmentation_id": sp.segmentation_id,
            });
            if let Ok(child) = db.get_port(&sp.port_id).await
                && let Some(m) = entry.as_object_mut()
            {
                m.insert("mac_address".to_owned(), Value::String(child.mac_address));
            }
            sub_ports.push(entry);
        }
        trunk_details = Some(json!({
            "trunk_id": t.id,
            "sub_ports": sub_ports,
        }));
    }
    let up_map = st.ovn.list_sb_port_up_map().await.unwrap_or_default();
    let live = up_map.get(&p.id).copied();
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "port": port_json_with_trunk_details(&p, live, trunk_details) })),
    ))
}

fn validate_vnic_type(vt: &str) -> Result<(), ApiError> {
    // 1:1 with `neutron_lib/api/definitions/portbindings.py:VNIC_TYPES`.
    const VALID: &[&str] = &[
        "normal",
        "direct",
        "macvtap",
        "direct-physical",
        "baremetal",
        "virtio-forwarder",
        "smart-nic",
        "vdpa",
        "remote-managed",
    ];
    if VALID.contains(&vt) {
        Ok(())
    } else {
        Err(ApiError::bad_request(format!(
            "Invalid input for binding:vnic_type. Reason: '{vt}' is not in {VALID:?}."
        )))
    }
}

fn validate_mac_address(mac: &str) -> Result<(), ApiError> {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        Ok(())
    } else {
        Err(ApiError::bad_request(format!(
            "Invalid input for mac_address. Reason: '{mac}' is not a valid MAC address."
        )))
    }
}

fn validate_allowed_address_pairs(aaps: &[AllowedAddressPair]) -> Result<(), ApiError> {
    for aap in aaps {
        let valid_ip = aap.ip_address.parse::<std::net::IpAddr>().is_ok()
            || aap.ip_address.parse::<ipnet::IpNet>().is_ok();
        if !valid_ip {
            return Err(ApiError::bad_request(format!(
                "Invalid input for allowed_address_pairs. Reason: '{}' is not a valid IP address or CIDR.",
                aap.ip_address
            )));
        }
        if !aap.mac_address.is_empty() {
            validate_mac_address(&aap.mac_address)?;
        }
    }
    Ok(())
}

pub async fn create_port(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "create_port", &PolicyTarget::default()).await?;
    let req = body
        .get("port")
        .ok_or_else(|| ApiError::bad_request("Missing 'port' body"))?;
    if req
        .get("binding:host_id")
        .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
    {
        authenticate_and_enforce(
            &st,
            &headers,
            "create_port:binding:host_id",
            &PolicyTarget::default(),
        )
        .await?;
    }
    let pid = req["project_id"]
        .as_str()
        .or_else(|| req["tenant_id"].as_str())
        .filter(|s| auth.is_admin && !s.is_empty())
        .unwrap_or(auth.project_id()?);
    let network_id = req["network_id"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("Missing port.network_id"))?;
    let net = st.db()?.get_network(network_id).await?;
    if !auth.is_owner(&net.project_id) && !net.shared {
        let rbac_ok = if let Some(p) = auth.identity.project_id.as_deref() {
            st.db()?
                .list_rbac_shared_network_ids_for_project(p)
                .await
                .map(|ids| ids.contains(&net.id))
                .unwrap_or(false)
        } else {
            false
        };
        if !rbac_ok {
            return Err(ApiError::forbidden(format!(
                "Not allowed to create port on network {network_id}"
            )));
        }
    }
    let fixed_ips = req.get("fixed_ips").and_then(|v| v.as_array()).map(|a| a.as_slice());
    let psec_opt = req["port_security_enabled"].as_bool();
    let device_owner = req["device_owner"].as_str().unwrap_or("");
    let sgs: Option<Vec<String>> = req.get("security_groups").and_then(|v| v.as_array()).map(|a| {
        a.iter().filter_map(|x| x.as_str().map(String::from)).collect()
    });
    if let Some(ref sg_ids) = sgs {
        for sg_id in sg_ids {
            let sg = st.db()?.get_security_group(sg_id).await?;
            if !auth.is_owner(&sg.project_id) && !sg.shared {
                return Err(ApiError::forbidden(format!(
                    "Not allowed to assign security group {sg_id} owned by another project"
                )));
            }
        }
    }
    // Ensure project's default SG is synced to OVN NB (including default egress rules)
    // whenever creating a port without explicit security_groups would auto-create it.
    let mut effective_sgs = sgs;
    if effective_sgs.is_none()
        && psec_opt.unwrap_or(true)
        && !device_owner.starts_with("network:")
        && let Ok((def_sg, created)) = st.db()?.ensure_default_security_group_with_flag(pid).await
    {
        if created && st.ml2.is_ovn_enabled() {
            if let Err(e) = st.ovn.sync_sg_create(&def_sg.id, &def_sg.name).await {
                error!(sg_id = %def_sg.id, error = %e, "OVN sync_sg_create for default SG failed");
            } else {
                for r in &def_sg.rules {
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
                            stateful: def_sg.stateful,
                        })
                        .await
                    {
                        error!(sg_id = %def_sg.id, rule_id = %r.id, error = %e, "OVN sync_sg_rule_create for default SG failed");
                    }
                }
            }
        }
        effective_sgs = Some(vec![def_sg.id]);
    }
    let aaps: Vec<AllowedAddressPair> = req["allowed_address_pairs"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| {
                    Some(AllowedAddressPair {
                        ip_address: x["ip_address"].as_str()?.to_string(),
                        mac_address: x["mac_address"].as_str().unwrap_or("").to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    validate_allowed_address_pairs(&aaps)?;
    if let Some(vt) = req["binding:vnic_type"].as_str() {
        validate_vnic_type(vt)?;
    }
    if psec_opt == Some(false)
        && effective_sgs.as_ref().is_some_and(|v| !v.is_empty())
    {
        return Err(ApiError::bad_request(
            "Security groups cannot be assigned when port_security_enabled is false.",
        ));
    }

    let mut p = st
        .db()?
        .create_port(
            pid,
            network_id,
            req["name"].as_str().unwrap_or(""),
            req["description"].as_str().unwrap_or(""),
            req["mac_address"].as_str(),
            req["admin_state_up"].as_bool().unwrap_or(true),
            req["device_id"].as_str().unwrap_or(""),
            device_owner,
            fixed_ips,
            effective_sgs.as_deref(),
            psec_opt,
            req["binding:host_id"].as_str(),
            req["binding:vnic_type"].as_str(),
            req.get("binding:profile"),
            &aaps,
        )
        .await?;

    if !p.binding_host_id.is_empty() {
        let seg = net.segments.first();
        let bind_ctx = crate::ml2::PortBindingContext {
            port_id: p.id.clone(),
            network_id: p.network_id.clone(),
            network_type: seg.map(|s| s.network_type.clone()),
            segmentation_id: seg.and_then(|s| s.segmentation_id),
            physical_network: seg.and_then(|s| s.physical_network.clone()),
            vnic_type: p.binding_vnic_type.clone(),
            host_id: Some(p.binding_host_id.clone()),
        };
        let (vif_type, vif_details) = match st.ml2.bind_port(&bind_ctx) {
            Some(res) => (res.vif_type, res.vif_details),
            None => ("binding_failed", json!({})),
        };
        if let Ok(updated) = st
            .db()?
            .apply_ml2_port_binding(
                &p.id,
                &p.binding_host_id,
                &p.binding_vnic_type,
                vif_type,
                &vif_details,
            )
            .await
        {
            p = updated;
        }
    }

    if let Some(qos_val) = req.get("qos_policy_id") {
        let qos_id = if qos_val.is_null() { None } else { qos_val.as_str() };
        if let Err(e) = st.db()?.set_port_qos_policy(&p.id, qos_id).await {
            let _ = st.db()?.delete_port(&p.id).await;
            return Err(ApiError::from(e));
        }
        p = st.db()?.get_port(&p.id).await?;
    }

    if st.ml2.is_ovn_enabled() {
        let spec = build_ovn_port_spec(&st, &p).await;
        if let Err(e) = st.ovn.sync_port_create(&spec).await {
            error!(port_id = %p.id, error = %e, "OVN sync_port_create failed; rolling back DB record");
            if let Err(rb_err) = st.db()?.delete_port(&p.id).await {
                error!(port_id = %p.id, error = %rb_err, "Rollback delete_port failed");
            }
            return Err(ApiError::from(e));
        }
        if let Err(e) = crate::handlers::qos_trunk::sync_port_qos_to_ovn(&st, &p).await {
            error!(port_id = %p.id, error = ?e, "OVN sync_port_qos failed; rolling back port");
            let _ = st.ovn.sync_port_delete(&p.id, &p.network_id).await;
            let _ = st.db()?.delete_port(&p.id).await;
            return Err(e);
        }
        st.metrics.inc_ovn();
    }

    if !p.binding_host_id.is_empty()
        && !p.device_id.is_empty()
        && p.device_owner.starts_with("compute:")
    {
        crate::nova_notifier::spawn_vif_plugged_notifier(
            st.clone(),
            p.id.clone(),
            p.device_id.clone(),
        );
    }

    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "port": port_json(&p, None) })),
    ))
}

pub async fn update_port(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "update_port", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_port(&id).await?;
    if !auth.is_admin && Some(existing.project_id.as_str()) != auth.identity.project_id.as_deref() {
        return Err(ApiError::forbidden("Not allowed to update port"));
    }
    let req = body
        .get("port")
        .ok_or_else(|| ApiError::bad_request("Missing 'port' body"))?;
    if req.get("binding:host_id").is_some_and(|v| !v.is_null()) {
        authenticate_and_enforce(
            &st,
            &headers,
            "update_port:binding:host_id",
            &PolicyTarget::default().with("project_id", existing.project_id.clone()),
        )
        .await?;
    }
    let sgs: Option<Vec<String>> = req.get("security_groups").and_then(|v| v.as_array()).map(|a| {
        a.iter().filter_map(|x| x.as_str().map(String::from)).collect()
    });
    let new_vnic_type = req["binding:vnic_type"].as_str();
    if let Some(vt) = new_vnic_type {
        validate_vnic_type(vt)?;
    }
    let effective_psec = req["port_security_enabled"]
        .as_bool()
        .unwrap_or(existing.port_security_enabled);
    if !effective_psec && sgs.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err(ApiError::bad_request(
            "Security groups cannot be assigned when port_security_enabled is false.",
        ));
    }
    let aaps: Option<Vec<AllowedAddressPair>> = req
        .get("allowed_address_pairs")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| {
                    Some(AllowedAddressPair {
                        ip_address: x["ip_address"].as_str()?.to_string(),
                        mac_address: x["mac_address"].as_str().unwrap_or(&existing.mac_address).to_string(),
                    })
                })
                .collect()
        });
    if let Some(ref pairs) = aaps {
        validate_allowed_address_pairs(pairs)?;
    }

    let mut p = st
        .db()?
        .update_port(
            &id,
            req["name"].as_str(),
            req["description"].as_str(),
            req["admin_state_up"].as_bool(),
            req["device_id"].as_str(),
            req["device_owner"].as_str(),
            sgs.as_deref(),
            req["port_security_enabled"].as_bool(),
            req["binding:host_id"].as_str(),
            new_vnic_type,
            req.get("binding:profile"),
            aaps.as_deref(),
        )
        .await?;

    if req.get("binding:host_id").is_some() || new_vnic_type.is_some() {
        if !p.binding_host_id.is_empty() {
            if let Ok(net) = st.db()?.get_network(&p.network_id).await {
                let seg = net.segments.first();
                let bind_ctx = crate::ml2::PortBindingContext {
                    port_id: p.id.clone(),
                    network_id: p.network_id.clone(),
                    network_type: seg.map(|s| s.network_type.clone()),
                    segmentation_id: seg.and_then(|s| s.segmentation_id),
                    physical_network: seg.and_then(|s| s.physical_network.clone()),
                    vnic_type: p.binding_vnic_type.clone(),
                    host_id: Some(p.binding_host_id.clone()),
                };
                let (vif_type, vif_details) = match st.ml2.bind_port(&bind_ctx) {
                    Some(res) => (res.vif_type, res.vif_details),
                    None => ("binding_failed", json!({})),
                };
                if let Ok(updated) = st
                    .db()?
                    .apply_ml2_port_binding(
                        &p.id,
                        &p.binding_host_id,
                        &p.binding_vnic_type,
                        vif_type,
                        &vif_details,
                    )
                    .await
                {
                    p = updated;
                }
            }
        }
    }

    if let Some(fixed_ips_val) = req.get("fixed_ips") {
        let arr = fixed_ips_val
            .as_array()
            .ok_or_else(|| ApiError::bad_request("port.fixed_ips must be a list"))?;
        p = st.db()?.update_port_fixed_ips(&p.id, arr).await?;
    }

    let qos_changed = if let Some(qos_val) = req.get("qos_policy_id") {
        let qos_id = if qos_val.is_null() { None } else { qos_val.as_str() };
        st.db()?.set_port_qos_policy(&p.id, qos_id).await?;
        p = st.db()?.get_port(&p.id).await?;
        true
    } else {
        false
    };

    if st.ml2.is_ovn_enabled() {
        let spec = build_ovn_port_spec(&st, &p).await;
        if let Err(e) = st.ovn.sync_port_update(&spec).await {
            error!(port_id = %p.id, error = %e, "OVN sync_port_update failed");
            return Err(ApiError::from(e));
        }
        if qos_changed {
            crate::handlers::qos_trunk::sync_port_qos_to_ovn(&st, &p).await?;
        }
        st.metrics.inc_ovn();
    }

    if !p.binding_host_id.is_empty()
        && !p.device_id.is_empty()
        && p.device_owner.starts_with("compute:")
    {
        crate::nova_notifier::spawn_vif_plugged_notifier(
            st.clone(),
            p.id.clone(),
            p.device_id.clone(),
        );
    }

    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "port": port_json(&p, None) })),
    ))
}

pub async fn delete_port(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "delete_port", &PolicyTarget::default()).await?;
    let existing = st.db()?.get_port(&id).await?;
    if !auth.is_admin && Some(existing.project_id.as_str()) != auth.identity.project_id.as_deref() {
        return Err(ApiError::forbidden("Not allowed to delete port"));
    }
    // Verify trunk/subport/routerport 409 guards BEFORE disassociating floating IPs.
    st.db()?.ensure_port_deletable(&id, false).await?;
    // Match Python Neutron L3 plugin: disassociate any floating IPs referencing this port
    // (DB + OVN NAT rule) before deleting the port row.
    let disassociated_fips = st.db()?.disassociate_floatingips_by_port(&id).await?;
    if st.ml2.is_ovn_enabled() {
        for (router_id, fip_addr) in disassociated_fips {
            if let Err(e) = st.ovn.sync_floatingip_disassociate(&router_id, &fip_addr).await {
                error!(port_id = %id, router_id = %router_id, floating_ip = %fip_addr, error = %e, "OVN sync_floatingip_disassociate failed");
            }
        }
    }
    let deleted = st.db()?.delete_port(&id).await?;
    if st.ml2.is_ovn_enabled() {
        if let Err(e) = st.ovn.sync_port_delete(&deleted.id, &deleted.network_id).await {
            error!(port_id = %deleted.id, error = %e, "OVN sync_port_delete failed");
            return Err(ApiError::from(e));
        }
        st.metrics.inc_ovn();
    }
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn list_port_bindings(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(port_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_port", &PolicyTarget::default()).await?;
    let p = st.db()?.get_port(&port_id).await?;
    if !auth.is_owner(&p.project_id) {
        return Err(ApiError::not_found(format!("Port {port_id}")));
    }
    let bindings = st.db()?.list_port_bindings(&port_id).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "bindings": bindings })),
    ))
}

pub async fn get_port_binding(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((port_id, host)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = authenticate_and_enforce(&st, &headers, "get_port", &PolicyTarget::default()).await?;
    let p = st.db()?.get_port(&port_id).await?;
    if !auth.is_owner(&p.project_id) {
        return Err(ApiError::not_found(format!("Port {port_id}")));
    }
    let binding = st.db()?.get_port_binding(&port_id, &host).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "binding": binding })),
    ))
}

pub async fn create_port_binding(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(port_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "create_port_binding", &PolicyTarget::default()).await?;
    let req = body
        .get("binding")
        .ok_or_else(|| ApiError::bad_request("Missing 'binding' body"))?;
    let host = req["host"]
        .as_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ApiError::bad_request("Missing binding.host"))?;
    let vnic_type = req["vnic_type"].as_str().unwrap_or("normal");
    let profile = req.get("profile").cloned().unwrap_or_else(|| json!({}));
    let binding = st
        .db()?
        .create_port_binding(&port_id, host, vnic_type, &profile)
        .await?;
    Ok((
        StatusCode::CREATED,
        standard_headers(),
        Json(json!({ "binding": binding })),
    ))
}

pub async fn delete_port_binding(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((port_id, host)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "delete_port_binding", &PolicyTarget::default()).await?;
    st.db()?.delete_port_binding(&port_id, &host).await?;
    Ok((StatusCode::NO_CONTENT, standard_headers()))
}

pub async fn activate_port_binding(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path((port_id, host)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "activate_port_binding", &PolicyTarget::default()).await?;
    let binding = st.db()?.activate_port_binding(&port_id, &host).await?;
    if st.ml2.is_ovn_enabled() {
        if let Ok(p) = st.db()?.get_port(&port_id).await {
            let spec = build_ovn_port_spec(&st, &p).await;
            if let Err(e) = st.ovn.sync_port_update(&spec).await {
                error!(port_id = %p.id, error = %e, "OVN sync_port_update failed during binding activation");
                return Err(ApiError::from(e));
            }
            st.metrics.inc_ovn();
            if !p.device_id.is_empty() && p.device_owner.starts_with("compute:") {
                crate::nova_notifier::spawn_vif_plugged_notifier(
                    st.clone(),
                    p.id.clone(),
                    p.device_id.clone(),
                );
            }
        }
    }
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "binding": binding })),
    ))
}
