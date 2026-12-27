use chrono::NaiveDateTime;
use neutron_db::*;
use serde_json::{Value, json};
use std::collections::HashMap;

pub fn fmt_ts(dt: Option<NaiveDateTime>) -> Option<String> {
    dt.map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

pub fn network_json(n: &NetworkRecord, default_azs: &[String]) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("id".into(), json!(n.id));
    obj.insert("name".into(), json!(n.name));
    obj.insert("tenant_id".into(), json!(n.project_id));
    obj.insert("project_id".into(), json!(n.project_id));
    obj.insert("admin_state_up".into(), json!(n.admin_state_up));
    obj.insert("mtu".into(), json!(n.mtu));
    obj.insert("status".into(), json!(n.status));
    obj.insert("subnets".into(), json!(n.subnets));
    obj.insert("shared".into(), json!(n.shared));
    obj.insert("router:external".into(), json!(n.external));
    obj.insert("is_default".into(), json!(n.is_default));
    obj.insert("port_security_enabled".into(), json!(n.port_security_enabled));
    obj.insert("availability_zone_hints".into(), json!(n.availability_zone_hints));
    obj.insert("availability_zones".into(), json!(default_azs));
    obj.insert("ipv4_address_scope".into(), Value::Null);
    obj.insert("ipv6_address_scope".into(), Value::Null);
    obj.insert("dns_domain".into(), json!(n.dns_domain.as_deref().unwrap_or("")));
    obj.insert("qos_policy_id".into(), json!(n.qos_policy_id));
    obj.insert("vlan_transparent".into(), json!(n.vlan_transparent));
    obj.insert("qinq".into(), json!(n.qinq));
    obj.insert("description".into(), json!(n.description));
    obj.insert("tags".into(), json!(n.tags));
    obj.insert("revision_number".into(), json!(n.revision_number));
    obj.insert("created_at".into(), json!(fmt_ts(n.created_at)));
    obj.insert("updated_at".into(), json!(fmt_ts(n.updated_at)));
    if let Some(seg) = n.segments.first() {
        obj.insert("provider:network_type".into(), json!(seg.network_type));
        obj.insert("provider:physical_network".into(), json!(seg.physical_network));
        obj.insert("provider:segmentation_id".into(), json!(seg.segmentation_id));
    }
    if n.segments.len() > 1 {
        let segs: Vec<Value> = n
            .segments
            .iter()
            .map(|s| {
                json!({
                    "provider:network_type": s.network_type,
                    "provider:physical_network": s.physical_network,
                    "provider:segmentation_id": s.segmentation_id
                })
            })
            .collect();
        obj.insert("segments".into(), Value::Array(segs));
    }
    Value::Object(obj)
}

pub fn subnet_json(s: &SubnetRecord) -> Value {
    json!({
        "id": s.id,
        "name": s.name,
        "tenant_id": s.project_id,
        "project_id": s.project_id,
        "network_id": s.network_id,
        "ip_version": s.ip_version,
        "subnetpool_id": s.subnetpool_id,
        "enable_dhcp": s.enable_dhcp,
        "ipv6_ra_mode": s.ipv6_ra_mode,
        "ipv6_address_mode": s.ipv6_address_mode,
        "gateway_ip": s.gateway_ip,
        "cidr": s.cidr,
        "allocation_pools": s.allocation_pools,
        "host_routes": s.host_routes,
        "dns_nameservers": s.dns_nameservers,
        "service_types": s.service_types,
        "dns_publish_fixed_ip": s.dns_publish_fixed_ip,
        "segment_id": s.segment_id,
        "description": s.description,
        "tags": s.tags,
        "revision_number": s.revision_number,
        "created_at": fmt_ts(s.created_at),
        "updated_at": fmt_ts(s.updated_at)
    })
}

pub fn port_json(p: &PortRecord, live_up: Option<bool>) -> Value {
    port_json_with_trunk_details(p, live_up, None)
}

pub fn port_json_with_trunk_details(
    p: &PortRecord,
    live_up: Option<bool>,
    trunk_details: Option<Value>,
) -> Value {
    let status = match live_up {
        Some(true) => "ACTIVE",
        _ => p.status.as_str(),
    };
    let mut obj = json!({
        "id": p.id,
        "name": p.name,
        "network_id": p.network_id,
        "tenant_id": p.project_id,
        "project_id": p.project_id,
        "mac_address": p.mac_address,
        "admin_state_up": p.admin_state_up,
        "status": status,
        "device_id": p.device_id,
        "device_owner": p.device_owner,
        "fixed_ips": p.fixed_ips,
        "allowed_address_pairs": p.allowed_address_pairs,
        "extra_dhcp_opts": p.extra_dhcp_opts,
        "security_groups": p.security_groups,
        "port_security_enabled": p.port_security_enabled,
        "binding:host_id": p.binding_host_id,
        "binding:vif_type": p.binding_vif_type,
        "binding:vnic_type": p.binding_vnic_type,
        "binding:profile": p.binding_profile,
        "binding:vif_details": p.binding_vif_details,
        "dns_name": p.dns_name,
        "dns_domain": p.dns_domain,
        "dns_assignment": [],
        "qos_policy_id": p.qos_policy_id,
        "qos_network_policy_id": p.qos_network_policy_id,
        "ip_allocation": p.ip_allocation,
        "description": p.description,
        "tags": p.tags,
        "revision_number": p.revision_number,
        "created_at": fmt_ts(p.created_at),
        "updated_at": fmt_ts(p.updated_at)
    });
    if let Some(td) = trunk_details
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("trunk_details".to_owned(), td);
    }
    obj
}

pub fn sg_rule_json(r: &SecurityGroupRuleRecord) -> Value {
    json!({
        "id": r.id,
        "tenant_id": r.project_id,
        "project_id": r.project_id,
        "security_group_id": r.security_group_id,
        "ethertype": r.ethertype,
        "direction": r.direction,
        "protocol": r.protocol,
        "port_range_min": r.port_range_min,
        "port_range_max": r.port_range_max,
        "remote_ip_prefix": r.remote_ip_prefix,
        "normalized_cidr": r.remote_ip_prefix,
        "remote_group_id": r.remote_group_id,
        "remote_address_group_id": r.remote_address_group_id,
        "belongs_to_default_sg": false,
        "description": r.description,
        "revision_number": r.revision_number,
        "created_at": fmt_ts(r.created_at),
        "updated_at": fmt_ts(r.updated_at)
    })
}

pub fn sg_json(g: &SecurityGroupRecord) -> Value {
    let rules: Vec<Value> = g.rules.iter().map(sg_rule_json).collect();
    json!({
        "id": g.id,
        "name": g.name,
        "stateful": g.stateful,
        "shared": g.shared,
        "tenant_id": g.project_id,
        "project_id": g.project_id,
        "description": g.description,
        "security_group_rules": rules,
        "tags": g.tags,
        "revision_number": g.revision_number,
        "created_at": fmt_ts(g.created_at),
        "updated_at": fmt_ts(g.updated_at)
    })
}

pub fn router_json(r: &RouterRecord, default_azs: &[String]) -> Value {
    json!({
        "id": r.id,
        "name": r.name,
        "tenant_id": r.project_id,
        "project_id": r.project_id,
        "admin_state_up": r.admin_state_up,
        "status": r.status,
        "external_gateway_info": r.external_gateway_info,
        "routes": r.routes,
        "distributed": r.distributed,
        "ha": r.ha,
        "flavor_id": r.flavor_id,
        "availability_zone_hints": r.availability_zone_hints,
        "availability_zones": default_azs,
        "enable_default_route_ecmp": r.enable_default_route_ecmp,
        "enable_default_route_bfd": r.enable_default_route_bfd,
        "description": r.description,
        "tags": r.tags,
        "revision_number": r.revision_number,
        "created_at": fmt_ts(r.created_at),
        "updated_at": fmt_ts(r.updated_at)
    })
}

pub fn fip_json(f: &FloatingIpRecord) -> Value {
    json!({
        "id": f.id,
        "tenant_id": f.project_id,
        "project_id": f.project_id,
        "floating_network_id": f.floating_network_id,
        "router_id": f.router_id,
        "fixed_ip_address": f.fixed_ip_address,
        "floating_ip_address": f.floating_ip_address,
        "port_id": f.fixed_port_id,
        "status": f.status,
        "qos_policy_id": f.qos_policy_id,
        "port_forwardings": f.port_forwardings,
        "description": f.description,
        "tags": f.tags,
        "revision_number": f.revision_number,
        "created_at": fmt_ts(f.created_at),
        "updated_at": fmt_ts(f.updated_at)
    })
}

pub fn rbac_json(p: &RbacPolicyRecord) -> Value {
    json!({
        "id": p.id,
        "tenant_id": p.project_id,
        "project_id": p.project_id,
        "object_type": p.object_type,
        "object_id": p.object_id,
        "action": p.action,
        "target_tenant": p.target_tenant,
        "target_project": p.target_tenant
    })
}

pub fn qos_policy_json(q: &QosPolicyRecord) -> Value {
    json!({
        "id": q.id,
        "name": q.name,
        "tenant_id": q.project_id,
        "project_id": q.project_id,
        "shared": q.shared,
        "is_default": q.is_default,
        "rules": q.rules,
        "description": q.description,
        "tags": q.tags,
        "revision_number": q.revision_number,
        "created_at": fmt_ts(q.created_at),
        "updated_at": fmt_ts(q.updated_at)
    })
}

pub fn trunk_json(t: &TrunkRecord) -> Value {
    json!({
        "id": t.id,
        "name": t.name,
        "tenant_id": t.project_id,
        "project_id": t.project_id,
        "port_id": t.port_id,
        "status": t.status,
        "admin_state_up": t.admin_state_up,
        "sub_ports": t.sub_ports,
        "description": t.description,
        "tags": t.tags,
        "revision_number": t.revision_number,
        "created_at": fmt_ts(t.created_at),
        "updated_at": fmt_ts(t.updated_at)
    })
}

pub fn subnetpool_json(sp: &SubnetPoolRecord) -> Value {
    json!({
        "id": sp.id,
        "name": sp.name,
        "tenant_id": sp.project_id,
        "project_id": sp.project_id,
        "ip_version": sp.ip_version,
        "default_prefixlen": sp.default_prefixlen,
        "min_prefixlen": sp.min_prefixlen,
        "max_prefixlen": sp.max_prefixlen,
        "shared": sp.shared,
        "default_quota": sp.default_quota,
        "address_scope_id": sp.address_scope_id,
        "is_default": sp.is_default,
        "prefixes": sp.prefixes,
        "description": sp.description,
        "tags": sp.tags,
        "revision_number": sp.revision_number,
        "created_at": fmt_ts(sp.created_at),
        "updated_at": fmt_ts(sp.updated_at)
    })
}

pub fn address_scope_json(a: &AddressScopeRecord) -> Value {
    json!({
        "id": a.id,
        "name": a.name,
        "tenant_id": a.project_id,
        "project_id": a.project_id,
        "shared": a.shared,
        "ip_version": a.ip_version
    })
}

pub fn address_group_json(g: &AddressGroupRecord) -> Value {
    json!({
        "id": g.id,
        "name": g.name,
        "tenant_id": g.project_id,
        "project_id": g.project_id,
        "addresses": g.addresses,
        "description": g.description,
        "revision_number": g.revision_number,
        "created_at": fmt_ts(g.created_at),
        "updated_at": fmt_ts(g.updated_at)
    })
}

pub fn db_agent_json(a: &AgentRecord) -> Value {
    json!({
        "id": a.id,
        "agent_type": a.agent_type,
        "binary": a.binary,
        "topic": a.topic,
        "host": a.host,
        "admin_state_up": a.admin_state_up,
        "alive": a.alive,
        "created_at": fmt_ts(a.created_at),
        "started_at": fmt_ts(a.started_at),
        "heartbeat_timestamp": fmt_ts(a.heartbeat_timestamp),
        "description": a.description,
        "configurations": a.configurations,
        "availability_zone": a.availability_zone,
        "resources_synced": a.resources_synced
    })
}

pub fn ovn_agent_json(oa: &neutron_ovn::OvnAgentInfo) -> Value {
    let created = oa.created_at.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let hb = oa.heartbeat_timestamp.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    json!({
        "id": oa.id,
        "agent_type": oa.agent_type,
        "binary": oa.binary,
        "topic": oa.topic,
        "host": oa.host,
        "admin_state_up": oa.admin_state_up,
        "alive": oa.alive,
        "created_at": created,
        "started_at": created,
        "heartbeat_timestamp": hb,
        "description": oa.description,
        "configurations": oa.configurations,
        "availability_zone": oa.availability_zone,
        "resources_synced": true
    })
}

/// Applies full Neutron v2.0 query semantics matching `neutron/api/api_common.py`:
/// - Multi-value OR per filter key (`?device_id=a&device_id=b` -> `device_id IN [a, b]`)
/// - Standard-attr tag filters (`tags`, `tags-any`, `not-tags`, `not-tags-any`)
/// - Sub-attribute `fixed_ips=ip_address=...` and `fixed_ips=subnet_id=...`
/// - Multi-key sorting (`sort_key` + `sort_dir`)
/// - Emulated pagination (`marker`, `limit`, `page_reverse`)
/// - Field projection (`fields=id&fields=name`)
pub fn filter_json_list(mut items: Vec<Value>, params: &[(String, String)]) -> Vec<Value> {
    let mut grouped: HashMap<&str, Vec<&str>> = HashMap::new();
    for (k, v) in params {
        grouped.entry(k.as_str()).or_default().push(v.as_str());
    }

    // 1. Attribute & tag filtering
    for (&k, values) in &grouped {
        if matches!(
            k,
            "fields" | "sort_key" | "sort_dir" | "limit" | "marker" | "page_reverse" | "verbose"
        ) {
            continue;
        }
        match k {
            "tags" => {
                let req_tags: Vec<&str> = values
                    .iter()
                    .flat_map(|v| v.split(','))
                    .filter(|s| !s.is_empty())
                    .collect();
                items.retain(|item| {
                    let itags = item.get("tags").and_then(|t| t.as_array());
                    req_tags.iter().all(|rt| {
                        itags
                            .map(|arr| arr.iter().any(|x| x.as_str() == Some(*rt)))
                            .unwrap_or(false)
                    })
                });
            }
            "tags-any" => {
                let req_tags: Vec<&str> = values
                    .iter()
                    .flat_map(|v| v.split(','))
                    .filter(|s| !s.is_empty())
                    .collect();
                items.retain(|item| {
                    let itags = item.get("tags").and_then(|t| t.as_array());
                    req_tags.iter().any(|rt| {
                        itags
                            .map(|arr| arr.iter().any(|x| x.as_str() == Some(*rt)))
                            .unwrap_or(false)
                    })
                });
            }
            "not-tags" => {
                let req_tags: Vec<&str> = values
                    .iter()
                    .flat_map(|v| v.split(','))
                    .filter(|s| !s.is_empty())
                    .collect();
                items.retain(|item| {
                    let itags = item.get("tags").and_then(|t| t.as_array());
                    !req_tags.iter().all(|rt| {
                        itags
                            .map(|arr| arr.iter().any(|x| x.as_str() == Some(*rt)))
                            .unwrap_or(false)
                    })
                });
            }
            "not-tags-any" => {
                let req_tags: Vec<&str> = values
                    .iter()
                    .flat_map(|v| v.split(','))
                    .filter(|s| !s.is_empty())
                    .collect();
                items.retain(|item| {
                    let itags = item.get("tags").and_then(|t| t.as_array());
                    !req_tags.iter().any(|rt| {
                        itags
                            .map(|arr| arr.iter().any(|x| x.as_str() == Some(*rt)))
                            .unwrap_or(false)
                    })
                });
            }
            _ => {
                items.retain(|item| match item.get(k) {
                    Some(Value::String(s)) => values.iter().any(|v| s == v),
                    Some(Value::Bool(b)) => {
                        let bs = b.to_string();
                        values.iter().any(|v| bs.eq_ignore_ascii_case(v))
                    }
                    Some(Value::Number(n)) => {
                        let ns = n.to_string();
                        values.iter().any(|v| ns == *v)
                    }
                    Some(Value::Array(arr)) => values.iter().any(|v| {
                        if let Some(ip) = v.strip_prefix("ip_address=") {
                            arr.iter().any(|x| x["ip_address"].as_str() == Some(ip))
                        } else if let Some(sid) = v.strip_prefix("subnet_id=") {
                            arr.iter().any(|x| x["subnet_id"].as_str() == Some(sid))
                        } else {
                            arr.iter().any(|x| x.as_str() == Some(*v))
                        }
                    }),
                    Some(Value::Null) => values.iter().any(|v| v.is_empty() || v.eq_ignore_ascii_case("null")),
                    _ => true,
                });
            }
        }
    }

    // 2. Multi-key sorting (sort_key + sort_dir)
    if let Some(sort_keys) = grouped.get("sort_key") {
        let sort_dirs = grouped.get("sort_dir");
        items.sort_by(|a, b| {
            for (idx, &sk) in sort_keys.iter().enumerate() {
                let asc = sort_dirs
                    .and_then(|d| d.get(idx))
                    .map(|d| !d.eq_ignore_ascii_case("desc"))
                    .unwrap_or(true);
                let va = a.get(sk).map(|v| v.to_string()).unwrap_or_default();
                let vb = b.get(sk).map(|v| v.to_string()).unwrap_or_default();
                let ord = if asc { va.cmp(&vb) } else { vb.cmp(&va) };
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            std::cmp::Ordering::Equal
        });
    }

    // 3. Pagination (marker, limit, page_reverse)
    let page_reverse = grouped
        .get("page_reverse")
        .and_then(|v| v.last())
        .map(|s| s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let marker = grouped
        .get("marker")
        .and_then(|v| v.last())
        .copied()
        .filter(|s| !s.is_empty());
    let limit = grouped
        .get("limit")
        .and_then(|v| v.last())
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&l| l > 0);

    if let Some(m) = marker {
        if let Some(pos) = items.iter().position(|x| x["id"].as_str() == Some(m)) {
            if page_reverse {
                let start = limit.map(|l| pos.saturating_sub(l)).unwrap_or(0);
                items = items[start..pos].to_vec();
            } else {
                items = items.split_off(pos + 1);
                if let Some(l) = limit {
                    items.truncate(l);
                }
            }
        } else {
            items.clear();
        }
    } else if let Some(l) = limit {
        if page_reverse {
            let start = items.len().saturating_sub(l);
            items = items[start..].to_vec();
        } else {
            items.truncate(l);
        }
    }

    // 4. Field projection (?fields=id&fields=name)
    if let Some(fields) = grouped.get("fields") {
        let wanted: Vec<&str> = fields.iter().copied().filter(|f| !f.is_empty()).collect();
        if !wanted.is_empty() {
            for item in &mut items {
                if let Some(obj) = item.as_object_mut() {
                    obj.retain(|k, _| wanted.iter().any(|w| w == k));
                }
            }
        }
    }

    items
}
