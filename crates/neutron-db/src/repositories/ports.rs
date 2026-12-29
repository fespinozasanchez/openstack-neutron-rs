use crate::{
    error::{DbError, map_conflict},
    ipam::{allocate_ip_from_pools, generate_mac},
    models::{AllowedAddressPair, ExtraDhcpOpt, FixedIp, PortRecord},
    store::NeutronStore,
};
use serde_json::{Value, json};
use sqlx::{MySql, Row};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

impl NeutronStore {
    pub async fn list_ports(&self) -> Result<Vec<PortRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT p.id, p.project_id, p.name, p.network_id, p.mac_address, p.admin_state_up,
                    p.status, p.device_id, p.device_owner, p.standard_attr_id, p.ip_allocation,
                    sa.revision_number, sa.description, sa.created_at, sa.updated_at,
                    b.host, b.vif_type, b.vnic_type, b.profile, b.vif_details,
                    psb.port_security_enabled,
                    pd.dns_name, pd.dns_domain,
                    qpp.policy_id AS qos_policy_id,
                    qnp.policy_id AS qos_network_policy_id
             FROM ports p
             JOIN standardattributes sa ON sa.id = p.standard_attr_id
             LEFT JOIN ml2_port_bindings b ON b.port_id = p.id AND b.status = 'ACTIVE'
             LEFT JOIN portsecuritybindings psb ON psb.port_id = p.id
             LEFT JOIN portdnses pd ON pd.port_id = p.id
             LEFT JOIN qos_port_policy_bindings qpp ON qpp.port_id = p.id
             LEFT JOIN qos_network_policy_bindings qnp ON qnp.network_id = p.network_id
             ORDER BY sa.created_at DESC, p.id",
        )
        .fetch_all(&self.pool)
        .await?;

        let ip_rows = sqlx::query("SELECT port_id, subnet_id, ip_address FROM ipallocations")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut ips_by_port: HashMap<String, Vec<FixedIp>> = HashMap::new();
        for r in ip_rows {
            if let Ok(Some(pid)) = r.try_get::<Option<String>, _>("port_id") {
                ips_by_port.entry(pid).or_default().push(FixedIp {
                    subnet_id: r.try_get("subnet_id")?,
                    ip_address: r.try_get("ip_address")?,
                });
            }
        }

        let sg_rows = sqlx::query("SELECT port_id, security_group_id FROM securitygroupportbindings")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut sgs_by_port: HashMap<String, Vec<String>> = HashMap::new();
        for r in sg_rows {
            let pid: String = r.try_get("port_id")?;
            sgs_by_port.entry(pid).or_default().push(r.try_get("security_group_id")?);
        }

        let aap_rows = sqlx::query("SELECT port_id, ip_address, mac_address FROM allowedaddresspairs")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut aap_by_port: HashMap<String, Vec<AllowedAddressPair>> = HashMap::new();
        for r in aap_rows {
            let pid: String = r.try_get("port_id")?;
            aap_by_port.entry(pid).or_default().push(AllowedAddressPair {
                ip_address: r.try_get("ip_address")?,
                mac_address: r.try_get("mac_address")?,
            });
        }

        let dhcp_rows = sqlx::query("SELECT port_id, opt_name, opt_value, ip_version FROM extradhcpopts")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut dhcp_by_port: HashMap<String, Vec<ExtraDhcpOpt>> = HashMap::new();
        for r in dhcp_rows {
            let pid: String = r.try_get("port_id")?;
            dhcp_by_port.entry(pid).or_default().push(ExtraDhcpOpt {
                opt_name: r.try_get("opt_name")?,
                opt_value: r.try_get("opt_value")?,
                ip_version: r.try_get::<Option<i32>, _>("ip_version")?.unwrap_or(4),
            });
        }

        let tags_map = self.load_tags_map().await.unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            let std_id: i64 = r.try_get("standard_attr_id")?;
            let prof_str: Option<String> = r.try_get("profile")?;
            let vif_str: Option<String> = r.try_get("vif_details")?;
            out.push(PortRecord {
                id: id.clone(),
                project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                name: r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                network_id: r.try_get("network_id")?,
                mac_address: r.try_get("mac_address")?,
                admin_state_up: r.try_get::<Option<i8>, _>("admin_state_up")?.unwrap_or(1) != 0,
                status: r.try_get::<Option<String>, _>("status")?.unwrap_or_else(|| "ACTIVE".into()),
                device_id: r.try_get::<Option<String>, _>("device_id")?.unwrap_or_default(),
                device_owner: r.try_get::<Option<String>, _>("device_owner")?.unwrap_or_default(),
                fixed_ips: ips_by_port.remove(&id).unwrap_or_default(),
                security_groups: sgs_by_port.remove(&id).unwrap_or_default(),
                allowed_address_pairs: aap_by_port.remove(&id).unwrap_or_default(),
                extra_dhcp_opts: dhcp_by_port.remove(&id).unwrap_or_default(),
                port_security_enabled: r.try_get::<Option<i8>, _>("port_security_enabled")?.unwrap_or(1) != 0,
                binding_host_id: r.try_get::<Option<String>, _>("host")?.unwrap_or_default(),
                binding_vif_type: r.try_get::<Option<String>, _>("vif_type")?.unwrap_or_else(|| "unbound".into()),
                binding_vnic_type: r.try_get::<Option<String>, _>("vnic_type")?.unwrap_or_else(|| "normal".into()),
                binding_profile: prof_str
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or_else(|| json!({})),
                binding_vif_details: vif_str
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or_else(|| json!({})),
                dns_name: r.try_get::<Option<String>, _>("dns_name")?.unwrap_or_default(),
                dns_domain: r.try_get::<Option<String>, _>("dns_domain")?.unwrap_or_default(),
                qos_policy_id: r.try_get("qos_policy_id")?,
                qos_network_policy_id: r.try_get("qos_network_policy_id")?,
                ip_allocation: r.try_get::<Option<String>, _>("ip_allocation")?.unwrap_or_else(|| "immediate".into()),
                standard_attr_id: std_id,
                revision_number: r.try_get::<Option<i64>, _>("revision_number")?.unwrap_or(0),
                description: r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                created_at: r.try_get("created_at")?,
                updated_at: r.try_get("updated_at")?,
                tags: tags_map.get(&std_id).cloned().unwrap_or_default(),
            });
        }
        Ok(out)
    }

    pub async fn get_port(&self, id: &str) -> Result<PortRecord, DbError> {
        self.list_ports()
            .await?
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| DbError::NotFound(format!("Port {id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_port(
        &self,
        project_id: &str,
        network_id: &str,
        name: &str,
        description: &str,
        mac_address: Option<&str>,
        admin_state_up: bool,
        device_id: &str,
        device_owner: &str,
        requested_fixed_ips: Option<&[Value]>,
        security_groups: Option<&[String]>,
        port_security_enabled: Option<bool>,
        binding_host_id: Option<&str>,
        binding_vnic_type: Option<&str>,
        binding_profile: Option<&Value>,
        allowed_address_pairs: &[AllowedAddressPair],
    ) -> Result<PortRecord, DbError> {
        let net = self.get_network(network_id).await?;
        let id = Uuid::new_v4().to_string();
        let mac = mac_address
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(generate_mac);
        let psec = port_security_enabled.unwrap_or(net.port_security_enabled);
        let std_id = self.create_standard_attr("ports", description).await?;

        sqlx::query::<MySql>(
            "INSERT INTO ports
             (project_id, id, name, network_id, mac_address, admin_state_up, status, device_id, device_owner, standard_attr_id, ip_allocation)
             VALUES (?, ?, ?, ?, ?, ?, 'DOWN', ?, ?, ?, 'immediate')",
        )
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(network_id)
        .bind(&mac)
        .bind(if admin_state_up { 1i8 } else { 0i8 })
        .bind(device_id)
        .bind(device_owner)
        .bind(std_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;

        let _ = sqlx::query::<MySql>(
            "INSERT INTO portsecuritybindings (port_id, port_security_enabled) VALUES (?, ?)",
        )
        .bind(&id)
        .bind(if psec { 1i8 } else { 0i8 })
        .execute(&self.pool)
        .await;

        // IPAM allocation
        let subnets = self.list_subnets().await?;
        let net_subs: Vec<_> = subnets.into_iter().filter(|s| s.network_id == network_id).collect();
        let allocated_ips = self.allocate_port_ips(&id, network_id, &net_subs, requested_fixed_ips).await?;
        for fip in &allocated_ips {
            sqlx::query::<MySql>(
                "INSERT INTO ipallocations (port_id, ip_address, subnet_id, network_id) VALUES (?, ?, ?, ?)",
            )
            .bind(&id)
            .bind(&fip.ip_address)
            .bind(&fip.subnet_id)
            .bind(network_id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        }

        // Security groups (default SG if port_security_enabled and none specified)
        let sgs: Vec<String> = match security_groups {
            Some(list) => list.to_vec(),
            None if psec && !device_owner.starts_with("network:") => {
                if let Ok(def_sg) = self.ensure_default_security_group(project_id).await {
                    vec![def_sg.id]
                } else {
                    Vec::new()
                }
            }
            None => Vec::new(),
        };
        for sg_id in &sgs {
            let _ = sqlx::query::<MySql>(
                "INSERT IGNORE INTO securitygroupportbindings (port_id, security_group_id) VALUES (?, ?)",
            )
            .bind(&id)
            .bind(sg_id)
            .execute(&self.pool)
            .await;
        }

        for aap in allowed_address_pairs {
            let _ = sqlx::query::<MySql>(
                "INSERT IGNORE INTO allowedaddresspairs (port_id, mac_address, ip_address) VALUES (?, ?, ?)",
            )
            .bind(&id)
            .bind(&aap.mac_address)
            .bind(&aap.ip_address)
            .execute(&self.pool)
            .await;
        }

        // ML2 OVN port binding
        let host = binding_host_id.unwrap_or("");
        let (vif_type, vif_details) = if !host.is_empty() {
            (
                "ovs",
                json!({
                    "port_filter": true,
                    "connectivity": "l2",
                    "bridge_name": "br-int",
                    "datapath_type": "system"
                }),
            )
        } else {
            ("unbound", json!({}))
        };
        let vnic_type = binding_vnic_type.unwrap_or("normal");
        let prof_str = binding_profile
            .map(|v| v.to_string())
            .unwrap_or_else(|| "{}".into());

        sqlx::query::<MySql>(
            "INSERT INTO ml2_port_bindings (port_id, host, vif_type, vnic_type, profile, vif_details, status)
             VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE')",
        )
        .bind(&id)
        .bind(host)
        .bind(vif_type)
        .bind(vnic_type)
        .bind(&prof_str)
        .bind(vif_details.to_string())
        .execute(&self.pool)
        .await?;

        self.get_port(&id).await
    }

    async fn allocate_port_ips(
        &self,
        _port_id: &str,
        network_id: &str,
        net_subs: &[crate::models::SubnetRecord],
        requested: Option<&[Value]>,
    ) -> Result<Vec<FixedIp>, DbError> {
        let mut used_rows = sqlx::query("SELECT subnet_id, ip_address FROM ipallocations WHERE network_id = ?")
            .bind(network_id)
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut used_by_sub: HashMap<String, HashSet<String>> = HashMap::new();
        for r in used_rows.drain(..) {
            let sid: String = r.try_get("subnet_id")?;
            let ip: String = r.try_get("ip_address")?;
            used_by_sub.entry(sid).or_default().insert(ip);
        }

        let mut out = Vec::new();
        match requested {
            Some(reqs) if reqs.is_empty() => return Ok(out),
            Some(reqs) => {
                for item in reqs {
                    let explicit_ip = item.get("ip_address").and_then(|v| v.as_str());
                    let explicit_sub = item.get("subnet_id").and_then(|v| v.as_str());
                    let target_sub = if let Some(sid) = explicit_sub {
                        net_subs.iter().find(|s| s.id == sid)
                    } else if let Some(ip_str) = explicit_ip {
                        ip_str.parse::<std::net::IpAddr>().ok().and_then(|ip| {
                            net_subs.iter().find(|s| {
                                s.cidr
                                    .parse::<ipnet::IpNet>()
                                    .map(|n| n.contains(&ip))
                                    .unwrap_or(false)
                            })
                        })
                    } else {
                        net_subs.first()
                    };
                    let sub = target_sub.ok_or_else(|| {
                        DbError::BadRequest("Could not match requested fixed_ip to any subnet on network".into())
                    })?;
                    let used = used_by_sub.entry(sub.id.clone()).or_default();
                    let ip = if let Some(eip) = explicit_ip {
                        if used.contains(eip) {
                            return Err(DbError::Conflict(format!("IP address {eip} already allocated")));
                        }
                        eip.to_string()
                    } else {
                        let pools: Vec<(String, String)> = sub
                            .allocation_pools
                            .iter()
                            .map(|p| (p.start.clone(), p.end.clone()))
                            .collect();
                        allocate_ip_from_pools(&pools, used, sub.gateway_ip.as_deref())?
                    };
                    used.insert(ip.clone());
                    out.push(FixedIp {
                        subnet_id: sub.id.clone(),
                        ip_address: ip,
                    });
                }
            }
            None => {
                if let Some(sub) = net_subs.iter().find(|s| s.ip_version == 4).or_else(|| net_subs.first()) {
                    let used = used_by_sub.entry(sub.id.clone()).or_default();
                    let pools: Vec<(String, String)> = sub
                        .allocation_pools
                        .iter()
                        .map(|p| (p.start.clone(), p.end.clone()))
                        .collect();
                    let ip = allocate_ip_from_pools(&pools, used, sub.gateway_ip.as_deref())?;
                    used.insert(ip.clone());
                    out.push(FixedIp {
                        subnet_id: sub.id.clone(),
                        ip_address: ip,
                    });
                }
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_port(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        admin_state_up: Option<bool>,
        device_id: Option<&str>,
        device_owner: Option<&str>,
        security_groups: Option<&[String]>,
        port_security_enabled: Option<bool>,
        binding_host_id: Option<&str>,
        binding_vnic_type: Option<&str>,
        binding_profile: Option<&Value>,
        allowed_address_pairs: Option<&[AllowedAddressPair]>,
    ) -> Result<PortRecord, DbError> {
        let cur = self.get_port(id).await?;
        sqlx::query::<MySql>(
            "UPDATE ports SET name = ?, admin_state_up = ?, device_id = ?, device_owner = ? WHERE id = ?",
        )
        .bind(name.unwrap_or(&cur.name))
        .bind(if admin_state_up.unwrap_or(cur.admin_state_up) { 1i8 } else { 0i8 })
        .bind(device_id.unwrap_or(&cur.device_id))
        .bind(device_owner.unwrap_or(&cur.device_owner))
        .bind(id)
        .execute(&self.pool)
        .await?;

        if let Some(ps) = port_security_enabled {
            let _ = sqlx::query::<MySql>(
                "INSERT INTO portsecuritybindings (port_id, port_security_enabled)
                 VALUES (?, ?) ON DUPLICATE KEY UPDATE port_security_enabled = VALUES(port_security_enabled)",
            )
            .bind(id)
            .bind(if ps { 1i8 } else { 0i8 })
            .execute(&self.pool)
            .await;
        }
        if let Some(sgs) = security_groups {
            sqlx::query::<MySql>("DELETE FROM securitygroupportbindings WHERE port_id = ?")
                .bind(id)
                .execute(&self.pool)
                .await?;
            for sg_id in sgs {
                let _ = sqlx::query::<MySql>(
                    "INSERT IGNORE INTO securitygroupportbindings (port_id, security_group_id) VALUES (?, ?)",
                )
                .bind(id)
                .bind(sg_id)
                .execute(&self.pool)
                .await;
            }
        }
        if let Some(aaps) = allowed_address_pairs {
            sqlx::query::<MySql>("DELETE FROM allowedaddresspairs WHERE port_id = ?")
                .bind(id)
                .execute(&self.pool)
                .await?;
            for aap in aaps {
                let _ = sqlx::query::<MySql>(
                    "INSERT IGNORE INTO allowedaddresspairs (port_id, mac_address, ip_address) VALUES (?, ?, ?)",
                )
                .bind(id)
                .bind(&aap.mac_address)
                .bind(&aap.ip_address)
                .execute(&self.pool)
                .await;
            }
        }
        if binding_host_id.is_some() || binding_vnic_type.is_some() || binding_profile.is_some() {
            let host = binding_host_id.unwrap_or(&cur.binding_host_id);
            let vnic_type = binding_vnic_type.unwrap_or(&cur.binding_vnic_type);
            let (vif_type, vif_details) = if binding_host_id.is_some() {
                if !host.is_empty() {
                    (
                        "ovs",
                        json!({
                            "port_filter": true,
                            "connectivity": "l2",
                            "bridge_name": "br-int",
                            "datapath_type": "system"
                        }),
                    )
                } else {
                    ("unbound", json!({}))
                }
            } else {
                (cur.binding_vif_type.as_str(), cur.binding_vif_details.clone())
            };
            let prof_str = binding_profile
                .map(|v| v.to_string())
                .unwrap_or_else(|| cur.binding_profile.to_string());
            sqlx::query::<MySql>("DELETE FROM ml2_port_bindings WHERE port_id = ?")
                .bind(id)
                .execute(&self.pool)
                .await?;
            sqlx::query::<MySql>(
                "INSERT INTO ml2_port_bindings (port_id, host, vif_type, vnic_type, profile, vif_details, status)
                 VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE')",
            )
            .bind(id)
            .bind(host)
            .bind(vif_type)
            .bind(vnic_type)
            .bind(&prof_str)
            .bind(vif_details.to_string())
            .execute(&self.pool)
            .await?;
        }

        self.bump_standard_attr(cur.standard_attr_id, description).await?;
        self.get_port(id).await
    }

    /// Sets or clears the port-level QoS policy binding in `qos_port_policy_bindings`.
    pub async fn set_port_qos_policy(
        &self,
        port_id: &str,
        qos_policy_id: Option<&str>,
    ) -> Result<(), DbError> {
        sqlx::query::<MySql>("DELETE FROM qos_port_policy_bindings WHERE port_id = ?")
            .bind(port_id)
            .execute(&self.pool)
            .await?;
        if let Some(pid) = qos_policy_id.map(str::trim).filter(|s| !s.is_empty()) {
            sqlx::query::<MySql>(
                "INSERT INTO qos_port_policy_bindings (policy_id, port_id) VALUES (?, ?)",
            )
            .bind(pid)
            .bind(port_id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        }
        Ok(())
    }

    /// Persist ML2 MechanismDriver port binding (`vif_type`, `vif_details`).
    pub async fn apply_ml2_port_binding(
        &self,
        port_id: &str,
        host: &str,
        vnic_type: &str,
        vif_type: &str,
        vif_details: &Value,
    ) -> Result<PortRecord, DbError> {
        sqlx::query::<MySql>(
            "UPDATE ml2_port_bindings SET host = ?, vnic_type = ?, vif_type = ?, vif_details = ? WHERE port_id = ?",
        )
        .bind(host)
        .bind(vnic_type)
        .bind(vif_type)
        .bind(vif_details.to_string())
        .bind(port_id)
        .execute(&self.pool)
        .await?;
        self.get_port(port_id).await
    }

    /// Disassociate any floating IPs referencing `fixed_port_id` (matching Python
    /// Neutron L3 plugin `disassociate_floatingips` called during `delete_port`).
    /// Returns `(router_id, floating_ip_address)` pairs for OVN NAT cleanup.
    pub async fn disassociate_floatingips_by_port(
        &self,
        port_id: &str,
    ) -> Result<Vec<(String, String)>, DbError> {
        let rows = sqlx::query(
            "SELECT id, router_id, floating_ip_address FROM floatingips WHERE fixed_port_id = ?",
        )
        .bind(port_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let fip_id: String = r.try_get("id")?;
            let router_id: Option<String> = r.try_get("router_id")?;
            let fip_addr: String = r.try_get("floating_ip_address")?;
            sqlx::query::<MySql>(
                "UPDATE floatingips SET fixed_port_id = NULL, fixed_ip_address = NULL, \
                 router_id = NULL, status = 'DOWN' WHERE id = ?",
            )
            .bind(&fip_id)
            .execute(&self.pool)
            .await?;
            if let Some(rid) = router_id {
                out.push((rid, fip_addr));
            }
        }
        Ok(out)
    }

    pub async fn delete_port(&self, id: &str) -> Result<PortRecord, DbError> {
        self.delete_port_internal(id, false).await
    }

    /// Checks trunk/subport/routerport 409 guards before any destructive side effect
    /// (such as disassociating floating IPs) runs on `DELETE /ports/{id}`.
    pub async fn ensure_port_deletable(&self, id: &str, allow_routerport: bool) -> Result<PortRecord, DbError> {
        let cur = self.get_port(id).await?;
        let trunk_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM trunks WHERE port_id = ?")
            .bind(id)
            .fetch_one(&self.pool)
            .await?;
        if trunk_cnt > 0 {
            return Err(DbError::Conflict(format!(
                "Port {id} is currently a parent port for a trunk"
            )));
        }
        let subport_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM subports WHERE port_id = ?")
            .bind(id)
            .fetch_one(&self.pool)
            .await?;
        if subport_cnt > 0 {
            return Err(DbError::Conflict(format!(
                "Port {id} is currently a subport for a trunk"
            )));
        }
        if !allow_routerport {
            let rp_cnt: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM routerports WHERE port_id = ?")
                    .bind(id)
                    .fetch_one(&self.pool)
                    .await?;
            if rp_cnt > 0 {
                return Err(DbError::Conflict(format!(
                    "Port {id} has device owner {owner} and is attached to a router",
                    owner = cur.device_owner
                )));
            }
        }
        Ok(cur)
    }

    pub(crate) async fn delete_port_internal(
        &self,
        id: &str,
        allow_routerport: bool,
    ) -> Result<PortRecord, DbError> {
        let cur = self.ensure_port_deletable(id, allow_routerport).await?;
        sqlx::query::<MySql>("DELETE FROM portforwardings WHERE internal_neutron_port_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM local_ip_associations WHERE fixed_port_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM ndp_proxies WHERE port_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM extradhcpopts WHERE port_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM portdnses WHERE port_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM qos_port_policy_bindings WHERE port_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM ipallocations WHERE port_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM ml2_port_bindings WHERE port_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM securitygroupportbindings WHERE port_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM allowedaddresspairs WHERE port_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM portsecuritybindings WHERE port_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM ports WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        self.delete_standard_attr(cur.standard_attr_id).await?;
        Ok(cur)
    }

    // --- Extended Port Bindings (binding-extended) ---

    pub async fn list_port_bindings(&self, port_id: &str) -> Result<Vec<Value>, DbError> {
        let _ = self.get_port(port_id).await?;
        let rows = sqlx::query(
            "SELECT host, vif_type, vnic_type, profile, vif_details, status
             FROM ml2_port_bindings WHERE port_id = ?",
        )
        .bind(port_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let prof_str: Option<String> = r.try_get("profile")?;
            let vif_str: Option<String> = r.try_get("vif_details")?;
            out.push(json!({
                "host": r.try_get::<String, _>("host")?,
                "vif_type": r.try_get::<Option<String>, _>("vif_type")?.unwrap_or_else(|| "unbound".into()),
                "vnic_type": r.try_get::<Option<String>, _>("vnic_type")?.unwrap_or_else(|| "normal".into()),
                "profile": prof_str.as_deref().and_then(|s| serde_json::from_str::<Value>(s).ok()).unwrap_or_else(|| json!({})),
                "vif_details": vif_str.as_deref().and_then(|s| serde_json::from_str::<Value>(s).ok()).unwrap_or_else(|| json!({})),
                "status": r.try_get::<Option<String>, _>("status")?.unwrap_or_else(|| "ACTIVE".into())
            }));
        }
        Ok(out)
    }

    pub async fn get_port_binding(&self, port_id: &str, host: &str) -> Result<Value, DbError> {
        self.list_port_bindings(port_id)
            .await?
            .into_iter()
            .find(|b| b["host"].as_str() == Some(host))
            .ok_or_else(|| DbError::NotFound(format!("PortBinding {port_id}/{host}")))
    }

    pub async fn create_port_binding(
        &self,
        port_id: &str,
        host: &str,
        vnic_type: &str,
        profile: &Value,
    ) -> Result<Value, DbError> {
        let _ = self.get_port(port_id).await?;
        let (vif_type, vif_details) = if !host.is_empty() {
            (
                "ovs",
                json!({
                    "port_filter": true,
                    "connectivity": "l2",
                    "bridge_name": "br-int",
                    "datapath_type": "system"
                }),
            )
        } else {
            ("unbound", json!({}))
        };
        let prof_str = profile.to_string();
        sqlx::query::<MySql>(
            "INSERT INTO ml2_port_bindings (port_id, host, vif_type, vnic_type, profile, vif_details, status)
             VALUES (?, ?, ?, ?, ?, ?, 'INACTIVE')",
        )
        .bind(port_id)
        .bind(host)
        .bind(vif_type)
        .bind(vnic_type)
        .bind(&prof_str)
        .bind(vif_details.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_port_binding(port_id, host).await
    }

    pub async fn delete_port_binding(&self, port_id: &str, host: &str) -> Result<(), DbError> {
        let _ = self.get_port(port_id).await?;
        let res = sqlx::query::<MySql>(
            "DELETE FROM ml2_port_bindings WHERE port_id = ? AND host = ?",
        )
        .bind(port_id)
        .bind(host)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("PortBinding {port_id}/{host}")));
        }
        Ok(())
    }

    pub async fn activate_port_binding(&self, port_id: &str, host: &str) -> Result<Value, DbError> {
        let port = self.get_port(port_id).await?;
        let _ = self.get_port_binding(port_id, host).await?;
        sqlx::query::<MySql>(
            "UPDATE ml2_port_bindings SET status = 'INACTIVE' WHERE port_id = ? AND host != ?",
        )
        .bind(port_id)
        .bind(host)
        .execute(&self.pool)
        .await?;
        sqlx::query::<MySql>(
            "UPDATE ml2_port_bindings SET status = 'ACTIVE' WHERE port_id = ? AND host = ?",
        )
        .bind(port_id)
        .bind(host)
        .execute(&self.pool)
        .await?;
        self.bump_standard_attr(port.standard_attr_id, None).await?;
        self.get_port_binding(port_id, host).await
    }

    pub async fn add_port_fixed_ip(
        &self,
        port_id: &str,
        subnet_id: &str,
        network_id: &str,
    ) -> Result<PortRecord, DbError> {
        let cur = self.get_port(port_id).await?;
        if cur.fixed_ips.iter().any(|f| f.subnet_id == subnet_id) {
            return Ok(cur);
        }
        let sub = self.get_subnet(subnet_id).await?;
        let req = vec![json!({ "subnet_id": subnet_id })];
        let allocated = self
            .allocate_port_ips(port_id, network_id, &[sub], Some(&req))
            .await?;
        for fip in &allocated {
            sqlx::query::<MySql>(
                "INSERT INTO ipallocations (port_id, ip_address, subnet_id, network_id) VALUES (?, ?, ?, ?)",
            )
            .bind(port_id)
            .bind(&fip.ip_address)
            .bind(&fip.subnet_id)
            .bind(network_id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        }
        self.bump_standard_attr(cur.standard_attr_id, None).await?;
        self.get_port(port_id).await
    }

    pub async fn remove_port_fixed_ip_for_subnet(
        &self,
        port_id: &str,
        subnet_id: &str,
    ) -> Result<PortRecord, DbError> {
        let cur = self.get_port(port_id).await?;
        sqlx::query::<MySql>("DELETE FROM ipallocations WHERE port_id = ? AND subnet_id = ?")
            .bind(port_id)
            .bind(subnet_id)
            .execute(&self.pool)
            .await?;
        self.bump_standard_attr(cur.standard_attr_id, None).await?;
        self.get_port(port_id).await
    }

    /// Replaces a port's `fixed_ips` list (1:1 with Neutron `_update_ips_for_port`).
    /// Reuses existing `(subnet_id, ip_address)` allocations on the same port and
    /// validates any new explicit IPs against other ports in the network.
    pub async fn update_port_fixed_ips(
        &self,
        port_id: &str,
        requested: &[Value],
    ) -> Result<PortRecord, DbError> {
        let cur = self.get_port(port_id).await?;
        let subnets = self.list_subnets().await?;
        let net_subs: Vec<_> = subnets
            .into_iter()
            .filter(|s| s.network_id == cur.network_id)
            .collect();
        let used_rows = sqlx::query(
            "SELECT subnet_id, ip_address FROM ipallocations WHERE network_id = ? AND port_id != ?",
        )
        .bind(&cur.network_id)
        .bind(port_id)
        .fetch_all(&self.pool)
        .await?;
        let mut used_by_sub: HashMap<String, HashSet<String>> = HashMap::new();
        for r in used_rows {
            let sid: String = r.try_get("subnet_id")?;
            let ip: String = r.try_get("ip_address")?;
            used_by_sub.entry(sid).or_default().insert(ip);
        }

        let mut new_ips: Vec<FixedIp> = Vec::with_capacity(requested.len());
        for item in requested {
            let explicit_ip = item.get("ip_address").and_then(Value::as_str);
            let explicit_sub = item.get("subnet_id").and_then(Value::as_str);
            let target_sub = if let Some(sid) = explicit_sub {
                net_subs.iter().find(|s| s.id == sid)
            } else if let Some(ip_str) = explicit_ip {
                ip_str.parse::<std::net::IpAddr>().ok().and_then(|ip| {
                    net_subs.iter().find(|s| {
                        s.cidr
                            .parse::<ipnet::IpNet>()
                            .map(|n| n.contains(&ip))
                            .unwrap_or(false)
                    })
                })
            } else {
                net_subs.first()
            };
            let sub = target_sub.ok_or_else(|| {
                DbError::BadRequest(
                    "Could not match requested fixed_ip to any subnet on network".into(),
                )
            })?;
            let used = used_by_sub.entry(sub.id.clone()).or_default();
            let ip = if let Some(eip) = explicit_ip {
                let parsed: std::net::IpAddr = eip
                    .parse()
                    .map_err(|_| DbError::BadRequest(format!("Invalid IP address: {eip}")))?;
                let cidr: ipnet::IpNet = sub
                    .cidr
                    .parse()
                    .map_err(|_| DbError::BadRequest(format!("Invalid subnet CIDR: {}", sub.cidr)))?;
                if !cidr.contains(&parsed) {
                    return Err(DbError::BadRequest(format!(
                        "IP address {eip} is not valid for subnet {}",
                        sub.id
                    )));
                }
                if used.contains(eip) {
                    return Err(DbError::Conflict(format!(
                        "IP address {eip} already allocated"
                    )));
                }
                eip.to_string()
            } else if let Some(existing) = cur
                .fixed_ips
                .iter()
                .find(|f| f.subnet_id == sub.id && !used.contains(&f.ip_address))
            {
                existing.ip_address.clone()
            } else {
                let pools: Vec<(String, String)> = sub
                    .allocation_pools
                    .iter()
                    .map(|p| (p.start.clone(), p.end.clone()))
                    .collect();
                allocate_ip_from_pools(&pools, used, sub.gateway_ip.as_deref())?
            };
            used.insert(ip.clone());
            new_ips.push(FixedIp {
                subnet_id: sub.id.clone(),
                ip_address: ip,
            });
        }

        sqlx::query::<MySql>("DELETE FROM ipallocations WHERE port_id = ?")
            .bind(port_id)
            .execute(&self.pool)
            .await?;
        for fip in &new_ips {
            sqlx::query::<MySql>(
                "INSERT INTO ipallocations (port_id, ip_address, subnet_id, network_id) VALUES (?, ?, ?, ?)",
            )
            .bind(port_id)
            .bind(&fip.ip_address)
            .bind(&fip.subnet_id)
            .bind(&cur.network_id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        }
        self.bump_standard_attr(cur.standard_attr_id, None).await?;
        self.get_port(port_id).await
    }
}
