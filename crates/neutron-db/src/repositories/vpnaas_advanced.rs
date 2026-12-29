use crate::{
    error::{DbError, map_conflict},
    store::NeutronStore,
};
use serde_json::{Value, json};
use sqlx::{MySql, Row};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct VpnExtGwRecord {
    pub id: String,
    pub project_id: String,
    pub router_id: String,
    pub status: String,
    pub gw_port_id: Option<String>,
    pub transit_port_id: Option<String>,
    pub transit_network_id: Option<String>,
    pub transit_subnet_id: Option<String>,
}

impl NeutronStore {
    // --- VPNaaS: VPN Ext Gateways (`vpn_ext_gws`) ---

    pub async fn get_vpn_ext_gw_by_router_id(
        &self,
        router_id: &str,
    ) -> Result<Option<VpnExtGwRecord>, DbError> {
        let row = sqlx::query(
            "SELECT id, project_id, router_id, status, gw_port_id, transit_port_id,
                    transit_network_id, transit_subnet_id
             FROM vpn_ext_gws WHERE router_id = ? LIMIT 1",
        )
        .bind(router_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(VpnExtGwRecord {
            id: r.try_get("id")?,
            project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
            router_id: r.try_get("router_id")?,
            status: r.try_get("status")?,
            gw_port_id: r.try_get("gw_port_id")?,
            transit_port_id: r.try_get("transit_port_id")?,
            transit_network_id: r.try_get("transit_network_id")?,
            transit_subnet_id: r.try_get("transit_subnet_id")?,
        }))
    }

    pub async fn create_vpn_ext_gw(
        &self,
        project_id: &str,
        router_id: &str,
        status: &str,
    ) -> Result<VpnExtGwRecord, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO vpn_ext_gws (id, project_id, router_id, status)
             VALUES (?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(project_id)
        .bind(router_id)
        .bind(status)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_vpn_ext_gw_by_router_id(router_id)
            .await?
            .ok_or_else(|| DbError::NotFound(format!("VpnExtGw for router {router_id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_vpn_ext_gw(
        &self,
        router_id: &str,
        status: &str,
        gw_port_id: Option<&str>,
        transit_port_id: Option<&str>,
        transit_network_id: Option<&str>,
        transit_subnet_id: Option<&str>,
    ) -> Result<(), DbError> {
        sqlx::query::<MySql>(
            "UPDATE vpn_ext_gws
             SET status = ?,
                 gw_port_id = COALESCE(?, gw_port_id),
                 transit_port_id = COALESCE(?, transit_port_id),
                 transit_network_id = COALESCE(?, transit_network_id),
                 transit_subnet_id = COALESCE(?, transit_subnet_id)
             WHERE router_id = ?",
        )
        .bind(status)
        .bind(gw_port_id)
        .bind(transit_port_id)
        .bind(transit_network_id)
        .bind(transit_subnet_id)
        .bind(router_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn delete_vpn_ext_gw(&self, router_id: &str) -> Result<(), DbError> {
        sqlx::query::<MySql>("DELETE FROM vpn_ext_gws WHERE router_id = ?")
            .bind(router_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn count_vpnservices_for_router(&self, router_id: &str) -> Result<i64, DbError> {
        let cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vpnservices WHERE router_id = ?")
            .bind(router_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(cnt)
    }

    pub async fn list_peer_cidrs_for_router(&self, router_id: &str) -> Result<Vec<String>, DbError> {
        let rows = sqlx::query(
            "SELECT ep.endpoint
             FROM ipsec_site_connections c
             JOIN vpnservices v ON v.id = c.vpnservice_id
             JOIN vpn_endpoints ep ON ep.endpoint_group_id = c.peer_ep_group_id
             WHERE v.router_id = ?",
        )
        .bind(router_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::new();
        for r in rows {
            if let Ok(cidr) = r.try_get::<String, _>("endpoint")
                && !cidr.is_empty()
                && !out.contains(&cidr)
            {
                out.push(cidr);
            }
        }
        Ok(out)
    }

    // --- VPNaaS: VPN Services, IKE Policies, IPSec Policies, Connections, Endpoint Groups ---

    pub async fn list_vpnservices(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, project_id, name, description, status, admin_state_up, subnet_id,
                    router_id, external_v4_ip, external_v6_ip, flavor_id
             FROM vpnservices",
        )
        .fetch_all(&self.pool)
        .await?;
        // Resolve real dedicated VPN gateway IPs from `vpn_ext_gws.gw_port_id`
        // (1:1 with `BaseOvnIPsecVPNDriver._get_gateway_ips`).
        let gw_rows = sqlx::query(
            "SELECT g.router_id, ia.ip_address
             FROM vpn_ext_gws g
             JOIN ipallocations ia ON ia.port_id = g.gw_port_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut gw_v4: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let mut gw_v6: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        for gr in gw_rows {
            if let (Ok(rid), Ok(ip)) = (
                gr.try_get::<String, _>("router_id"),
                gr.try_get::<String, _>("ip_address"),
            ) {
                if ip.contains(':') {
                    gw_v6.entry(rid).or_insert(ip);
                } else {
                    gw_v4.entry(rid).or_insert(ip);
                }
            }
        }
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            let rid: String = r.try_get("router_id")?;
            let ext_v4 = r
                .try_get::<Option<String>, _>("external_v4_ip")?
                .filter(|s| !s.is_empty())
                .or_else(|| gw_v4.get(&rid).cloned());
            let ext_v6 = r
                .try_get::<Option<String>, _>("external_v6_ip")?
                .filter(|s| !s.is_empty())
                .or_else(|| gw_v6.get(&rid).cloned());
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                "status": r.try_get::<String, _>("status")?,
                "admin_state_up": r.try_get::<Option<i8>, _>("admin_state_up")?.unwrap_or(1) != 0,
                "subnet_id": r.try_get::<Option<String>, _>("subnet_id")?,
                "router_id": rid,
                "external_v4_ip": ext_v4,
                "external_v6_ip": ext_v6,
                "flavor_id": r.try_get::<Option<String>, _>("flavor_id")?
            }));
        }
        Ok(out)
    }

    pub async fn create_vpnservice(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        router_id: &str,
        subnet_id: Option<&str>,
        admin_state_up: bool,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO vpnservices (project_id, id, name, description, status, admin_state_up, subnet_id, router_id)
             VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(description)
        .bind(if admin_state_up { 1i8 } else { 0i8 })
        .bind(subnet_id)
        .bind(router_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.list_vpnservices()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(&id))
            .ok_or_else(|| DbError::NotFound(format!("VPNService {id}")))
    }

    pub async fn get_vpnservice(&self, id: &str) -> Result<Value, DbError> {
        self.list_vpnservices()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("VPNService {id}")))
    }

    /// Returns full `make_vpnservice_dict` payloads for `neutron_ovn_vpn_agent`'s
    /// `ipsec_driver` RPC `get_vpn_services_on_host(host)` (1:1 with `base_ipsec.py` + `ovn_ipsec.py`).
    pub async fn rpc_get_vpn_services_on_host(&self, host: &str) -> Result<Vec<Value>, DbError> {
        let services = self.list_vpnservices().await?;
        if services.is_empty() {
            return Ok(Vec::new());
        }
        // Only return routers that have an ACTIVE `vpn_ext_gws` entry with both
        // `gw_port_id` and `transit_port_id` bound to `host` (if host is bound).
        let gw_ext_rows = sqlx::query(
            "SELECT g.router_id, g.gw_port_id, g.transit_port_id, g.status, pb.host AS transit_host
             FROM vpn_ext_gws g
             LEFT JOIN ml2_port_bindings pb ON pb.port_id = g.transit_port_id
             WHERE g.status = 'ACTIVE' AND g.gw_port_id IS NOT NULL AND g.transit_port_id IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut eligible_routers: std::collections::HashSet<String> = std::collections::HashSet::new();
        for gr in gw_ext_rows {
            let Ok(rid) = gr.try_get::<String, _>("router_id") else {
                continue;
            };
            let thost = gr
                .try_get::<Option<String>, _>("transit_host")
                .ok()
                .flatten()
                .unwrap_or_default();
            if !host.is_empty() && !thost.is_empty() && thost != host {
                continue;
            }
            eligible_routers.insert(rid);
        }
        if eligible_routers.is_empty() {
            return Ok(Vec::new());
        }
        let conns = sqlx::query(
            "SELECT id, project_id, name, description, peer_address, peer_id, route_mode, mtu,
                    initiator, auth_mode, psk, dpd_action, dpd_interval, dpd_timeout, status,
                    admin_state_up, vpnservice_id, ipsecpolicy_id, ikepolicy_id,
                    local_ep_group_id, peer_ep_group_id, local_id
             FROM ipsec_site_connections",
        )
        .fetch_all(&self.pool)
        .await?;
        if conns.is_empty() {
            return Ok(Vec::new());
        }
        let ike_policies = self.list_ikepolicies().await?;
        let ipsec_policies = self.list_ipsecpolicies().await?;
        let ep_groups = self.list_vpn_endpoint_groups().await?;
        let subnet_rows = sqlx::query("SELECT id, cidr FROM subnets")
            .fetch_all(&self.pool)
            .await?;
        let peer_cidr_rows = sqlx::query(
            "SELECT ipsec_site_connection_id, cidr FROM ipsecpeercidrs",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut legacy_peer_cidrs: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for pcr in peer_cidr_rows {
            if let (Ok(cid), Ok(cidr)) = (
                pcr.try_get::<String, _>("ipsec_site_connection_id"),
                pcr.try_get::<String, _>("cidr"),
            ) {
                legacy_peer_cidrs.entry(cid).or_default().push(cidr);
            }
        }
        let mut subnet_cidrs: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for sr in subnet_rows {
            if let (Ok(id), Ok(cidr)) = (sr.try_get::<String, _>("id"), sr.try_get::<String, _>("cidr")) {
                subnet_cidrs.insert(id, cidr);
            }
        }
        // Resolve router gateway IPv4/IPv6 from `vpn_ext_gws.gw_port_id` (falling back to `routers.gw_port_id`).
        let gw_rows = sqlx::query(
            "SELECT g.router_id AS router_id, ia.ip_address AS ip
             FROM vpn_ext_gws g
             JOIN ipallocations ia ON ia.port_id = g.gw_port_id",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut router_gw_v4: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut router_gw_v6: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for gr in gw_rows {
            if let (Ok(rid), Ok(ip)) = (
                gr.try_get::<String, _>("router_id"),
                gr.try_get::<String, _>("ip"),
            ) {
                if ip.contains(':') {
                    router_gw_v6.entry(rid).or_insert(ip);
                } else {
                    router_gw_v4.entry(rid).or_insert(ip);
                }
            }
        }

        let mut out = Vec::new();
        for svc in services {
            let svc_id = svc["id"].as_str().unwrap_or_default();
            let router_id = svc["router_id"].as_str().unwrap_or_default();
            if !eligible_routers.contains(router_id) {
                continue;
            }
            let ext_v4 = svc["external_v4_ip"]
                .as_str()
                .map(String::from)
                .or_else(|| router_gw_v4.get(router_id).cloned());
            let ext_v6 = svc["external_v6_ip"]
                .as_str()
                .map(String::from)
                .or_else(|| router_gw_v6.get(router_id).cloned());
            let ext_ip = ext_v4.clone().or_else(|| ext_v6.clone());

            let mut svc_conns = Vec::new();
            let mut first_local_cidr: Option<String> = svc["subnet_id"]
                .as_str()
                .and_then(|sid| subnet_cidrs.get(sid).cloned());

            for r in &conns {
                let c_svc_id: String = r.try_get("vpnservice_id")?;
                if c_svc_id != svc_id {
                    continue;
                }
                let ike_id: String = r.try_get("ikepolicy_id")?;
                let ipsec_id: String = r.try_get("ipsecpolicy_id")?;
                let Some(ike) = ike_policies.iter().find(|p| p["id"].as_str() == Some(&ike_id)) else {
                    continue;
                };
                let Some(ipsec) = ipsec_policies.iter().find(|p| p["id"].as_str() == Some(&ipsec_id)) else {
                    continue;
                };
                let local_ep_id: Option<String> = r.try_get("local_ep_group_id")?;
                let peer_ep_id: Option<String> = r.try_get("peer_ep_group_id")?;
                let mut local_cidrs: Vec<String> = Vec::new();
                if let Some(ref lid) = local_ep_id
                    && let Some(epg) = ep_groups.iter().find(|g| g["id"].as_str() == Some(lid))
                    && let Some(eps) = epg["endpoints"].as_array()
                {
                    for ep in eps {
                        if let Some(s) = ep.as_str() {
                            if epg["type"].as_str() == Some("subnet") {
                                if let Some(cidr) = subnet_cidrs.get(s) {
                                    local_cidrs.push(cidr.clone());
                                }
                            } else {
                                local_cidrs.push(s.to_string());
                            }
                        }
                    }
                }
                if local_cidrs.is_empty()
                    && let Some(ref c) = first_local_cidr
                {
                    local_cidrs.push(c.clone());
                }
                if first_local_cidr.is_none() {
                    first_local_cidr = local_cidrs.first().cloned();
                }
                let mut peer_cidrs: Vec<String> = Vec::new();
                if let Some(ref pid) = peer_ep_id
                    && let Some(epg) = ep_groups.iter().find(|g| g["id"].as_str() == Some(pid))
                    && let Some(eps) = epg["endpoints"].as_array()
                {
                    for ep in eps {
                        if let Some(s) = ep.as_str() {
                            peer_cidrs.push(s.to_string());
                        }
                    }
                } else {
                    let conn_id: String = r.try_get("id")?;
                    if let Some(legacy) = legacy_peer_cidrs.get(&conn_id) {
                        peer_cidrs.extend(legacy.iter().cloned());
                    }
                }
                let peer_address: String = r.try_get("peer_address")?;
                let raw_peer_id: String = r.try_get("peer_id")?;
                let peer_id = if raw_peer_id.parse::<std::net::IpAddr>().is_ok()
                    || raw_peer_id.starts_with('@')
                {
                    raw_peer_id
                } else {
                    format!("@{raw_peer_id}")
                };
                let raw_local_id: Option<String> = r.try_get("local_id")?;
                let local_id = raw_local_id.map(|lid| {
                    if lid.is_empty()
                        || lid.parse::<std::net::IpAddr>().is_ok()
                        || lid.starts_with('@')
                    {
                        lid
                    } else {
                        format!("@{lid}")
                    }
                });
                let local_ip_vers = local_cidrs
                    .first()
                    .filter(|c| c.contains(':'))
                    .map(|_| 6)
                    .unwrap_or(4);
                let conn_ext_ip = if peer_address.contains(':') {
                    ext_v6.clone().or_else(|| ext_ip.clone())
                } else {
                    ext_v4.clone().or_else(|| ext_ip.clone())
                };
                let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
                svc_conns.push(json!({
                    "id": r.try_get::<String, _>("id")?,
                    "project_id": pid,
                    "tenant_id": pid,
                    "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                    "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                    "peer_address": peer_address,
                    "peer_id": peer_id,
                    "local_id": local_id,
                    "route_mode": r.try_get::<String, _>("route_mode")?,
                    "mtu": r.try_get::<i32, _>("mtu")?,
                    "initiator": r.try_get::<String, _>("initiator")?,
                    "auth_mode": r.try_get::<String, _>("auth_mode")?,
                    "psk": r.try_get::<String, _>("psk")?,
                    "dpd_action": r.try_get::<String, _>("dpd_action")?,
                    "dpd_interval": r.try_get::<i32, _>("dpd_interval")?,
                    "dpd_timeout": r.try_get::<i32, _>("dpd_timeout")?,
                    "status": r.try_get::<String, _>("status")?,
                    "admin_state_up": r.try_get::<Option<i8>, _>("admin_state_up")?.unwrap_or(1) != 0,
                    "vpnservice_id": svc_id,
                    "ikepolicy_id": ike_id,
                    "ipsecpolicy_id": ipsec_id,
                    "ikepolicy": ike,
                    "ipsecpolicy": ipsec,
                    "local_ep_group_id": local_ep_id,
                    "peer_ep_group_id": peer_ep_id,
                    "local_cidrs": local_cidrs,
                    "peer_cidrs": peer_cidrs,
                    "local_ip_vers": local_ip_vers,
                    "external_ip": conn_ext_ip
                }));
            }
            if svc_conns.is_empty() {
                continue;
            }
            let mut svc_dict = svc.clone();
            if let Some(obj) = svc_dict.as_object_mut() {
                obj.insert("external_v4_ip".into(), json!(ext_v4));
                obj.insert("external_v6_ip".into(), json!(ext_v6));
                obj.insert("external_ip".into(), json!(ext_ip));
                obj.insert("subnet".into(), json!({ "cidr": first_local_cidr }));
                obj.insert("ipsec_site_connections".into(), Value::Array(svc_conns));
            }
            out.push(svc_dict);
        }
        Ok(out)
    }

    /// Persist real `vpnservices` and `ipsec_site_connections` statuses reported by `neutron_ovn_vpn_agent`.
    pub async fn rpc_update_vpn_status(&self, status_list: &[Value]) -> Result<usize, DbError> {
        let mut updated = 0usize;
        for entry in status_list {
            if let (Some(svc_id), Some(st)) = (
                entry.get("id").and_then(Value::as_str),
                entry.get("status").and_then(Value::as_str),
            ) {
                let res = sqlx::query::<MySql>(
                    "UPDATE vpnservices SET status = ? WHERE id = ?",
                )
                .bind(st)
                .bind(svc_id)
                .execute(&self.pool)
                .await?;
                updated += res.rows_affected() as usize;
            }
            if let Some(conns) = entry.get("ipsec_site_connections").and_then(Value::as_object) {
                for (conn_id, cobj) in conns {
                    if let Some(cst) = cobj.get("status").and_then(Value::as_str) {
                        let res = sqlx::query::<MySql>(
                            "UPDATE ipsec_site_connections SET status = ? WHERE id = ?",
                        )
                        .bind(cst)
                        .bind(conn_id)
                        .execute(&self.pool)
                        .await?;
                        updated += res.rows_affected() as usize;
                    }
                }
            }
        }
        Ok(updated)
    }

    pub async fn update_vpnservice(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        admin_state_up: Option<bool>,
    ) -> Result<Value, DbError> {
        let cur = self.get_vpnservice(id).await?;
        let n = name.unwrap_or(cur["name"].as_str().unwrap_or_default());
        let d = description.unwrap_or(cur["description"].as_str().unwrap_or_default());
        let up = admin_state_up.unwrap_or(cur["admin_state_up"].as_bool().unwrap_or(true));
        sqlx::query::<MySql>(
            "UPDATE vpnservices SET name = ?, description = ?, admin_state_up = ? WHERE id = ?",
        )
        .bind(n)
        .bind(d)
        .bind(if up { 1i8 } else { 0i8 })
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.get_vpnservice(id).await
    }

    pub async fn delete_vpnservice(&self, id: &str) -> Result<(), DbError> {
        let in_use: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ipsec_site_connections WHERE vpnservice_id = ?",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        if in_use > 0 {
            return Err(DbError::Conflict(format!(
                "VPNService {id} is still in use by one or more IPSec site connections"
            )));
        }
        let res = sqlx::query::<MySql>("DELETE FROM vpnservices WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("VPNService {id}")));
        }
        Ok(())
    }

    pub async fn list_ikepolicies(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, project_id, name, description, auth_algorithm, encryption_algorithm,
                    phase1_negotiation_mode, lifetime_units, lifetime_value, ike_version, pfs
             FROM ikepolicies",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            let lt_units: String = r.try_get("lifetime_units")?;
            let lt_value: i32 = r.try_get("lifetime_value")?;
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                "auth_algorithm": r.try_get::<String, _>("auth_algorithm")?,
                "encryption_algorithm": r.try_get::<String, _>("encryption_algorithm")?,
                "phase1_negotiation_mode": r.try_get::<String, _>("phase1_negotiation_mode")?,
                "lifetime_units": lt_units,
                "lifetime_value": lt_value,
                "lifetime": {
                    "units": lt_units,
                    "value": lt_value
                },
                "ike_version": r.try_get::<String, _>("ike_version")?,
                "pfs": r.try_get::<String, _>("pfs")?
            }));
        }
        Ok(out)
    }

    pub async fn get_ikepolicy(&self, id: &str) -> Result<Value, DbError> {
        self.list_ikepolicies()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("IKEPolicy {id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_ikepolicy(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        auth_algorithm: &str,
        encryption_algorithm: &str,
        phase1_negotiation_mode: &str,
        lifetime_units: &str,
        lifetime_value: i32,
        ike_version: &str,
        pfs: &str,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO ikepolicies
             (project_id, id, name, description, auth_algorithm, encryption_algorithm,
              phase1_negotiation_mode, lifetime_units, lifetime_value, ike_version, pfs)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(description)
        .bind(auth_algorithm)
        .bind(encryption_algorithm)
        .bind(phase1_negotiation_mode)
        .bind(lifetime_units)
        .bind(lifetime_value)
        .bind(ike_version)
        .bind(pfs)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_ikepolicy(&id).await
    }

    pub async fn update_ikepolicy(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        auth_algorithm: Option<&str>,
        encryption_algorithm: Option<&str>,
        pfs: Option<&str>,
    ) -> Result<Value, DbError> {
        let cur = self.get_ikepolicy(id).await?;
        sqlx::query::<MySql>(
            "UPDATE ikepolicies SET name = ?, description = ?, auth_algorithm = ?, encryption_algorithm = ?, pfs = ? WHERE id = ?",
        )
        .bind(name.unwrap_or(cur["name"].as_str().unwrap_or_default()))
        .bind(description.unwrap_or(cur["description"].as_str().unwrap_or_default()))
        .bind(auth_algorithm.unwrap_or(cur["auth_algorithm"].as_str().unwrap_or("sha1")))
        .bind(encryption_algorithm.unwrap_or(cur["encryption_algorithm"].as_str().unwrap_or("aes-128")))
        .bind(pfs.unwrap_or(cur["pfs"].as_str().unwrap_or("group5")))
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.get_ikepolicy(id).await
    }

    pub async fn delete_ikepolicy(&self, id: &str) -> Result<(), DbError> {
        let in_use: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ipsec_site_connections WHERE ikepolicy_id = ?",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        if in_use > 0 {
            return Err(DbError::Conflict(format!(
                "IKEPolicy {id} is still in use by one or more IPSec site connections"
            )));
        }
        let res = sqlx::query::<MySql>("DELETE FROM ikepolicies WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("IKEPolicy {id}")));
        }
        Ok(())
    }

    pub async fn list_ipsecpolicies(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, project_id, name, description, transform_protocol, auth_algorithm,
                    encryption_algorithm, encapsulation_mode, lifetime_units, lifetime_value, pfs
             FROM ipsecpolicies",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            let lt_units: String = r.try_get("lifetime_units")?;
            let lt_value: i32 = r.try_get("lifetime_value")?;
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                "transform_protocol": r.try_get::<String, _>("transform_protocol")?,
                "auth_algorithm": r.try_get::<String, _>("auth_algorithm")?,
                "encryption_algorithm": r.try_get::<String, _>("encryption_algorithm")?,
                "encapsulation_mode": r.try_get::<String, _>("encapsulation_mode")?,
                "lifetime_units": lt_units,
                "lifetime_value": lt_value,
                "lifetime": {
                    "units": lt_units,
                    "value": lt_value
                },
                "pfs": r.try_get::<String, _>("pfs")?
            }));
        }
        Ok(out)
    }

    pub async fn get_ipsecpolicy(&self, id: &str) -> Result<Value, DbError> {
        self.list_ipsecpolicies()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("IPSecPolicy {id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_ipsecpolicy(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        transform_protocol: &str,
        auth_algorithm: &str,
        encryption_algorithm: &str,
        encapsulation_mode: &str,
        lifetime_units: &str,
        lifetime_value: i32,
        pfs: &str,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO ipsecpolicies
             (project_id, id, name, description, transform_protocol, auth_algorithm,
              encryption_algorithm, encapsulation_mode, lifetime_units, lifetime_value, pfs)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(description)
        .bind(transform_protocol)
        .bind(auth_algorithm)
        .bind(encryption_algorithm)
        .bind(encapsulation_mode)
        .bind(lifetime_units)
        .bind(lifetime_value)
        .bind(pfs)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_ipsecpolicy(&id).await
    }

    pub async fn update_ipsecpolicy(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        auth_algorithm: Option<&str>,
        encryption_algorithm: Option<&str>,
        pfs: Option<&str>,
    ) -> Result<Value, DbError> {
        let cur = self.get_ipsecpolicy(id).await?;
        sqlx::query::<MySql>(
            "UPDATE ipsecpolicies SET name = ?, description = ?, auth_algorithm = ?, encryption_algorithm = ?, pfs = ? WHERE id = ?",
        )
        .bind(name.unwrap_or(cur["name"].as_str().unwrap_or_default()))
        .bind(description.unwrap_or(cur["description"].as_str().unwrap_or_default()))
        .bind(auth_algorithm.unwrap_or(cur["auth_algorithm"].as_str().unwrap_or("sha1")))
        .bind(encryption_algorithm.unwrap_or(cur["encryption_algorithm"].as_str().unwrap_or("aes-128")))
        .bind(pfs.unwrap_or(cur["pfs"].as_str().unwrap_or("group5")))
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.get_ipsecpolicy(id).await
    }

    pub async fn delete_ipsecpolicy(&self, id: &str) -> Result<(), DbError> {
        let in_use: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ipsec_site_connections WHERE ipsecpolicy_id = ?",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        if in_use > 0 {
            return Err(DbError::Conflict(format!(
                "IPSecPolicy {id} is still in use by one or more IPSec site connections"
            )));
        }
        let res = sqlx::query::<MySql>("DELETE FROM ipsecpolicies WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("IPSecPolicy {id}")));
        }
        Ok(())
    }

    pub async fn list_ipsec_site_connections(&self) -> Result<Vec<Value>, DbError> {
        let peer_rows = sqlx::query(
            "SELECT ipsec_site_connection_id, cidr FROM ipsecpeercidrs ORDER BY cidr ASC",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut peer_map: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for pr in peer_rows {
            if let (Ok(cid), Ok(cidr)) = (
                pr.try_get::<String, _>("ipsec_site_connection_id"),
                pr.try_get::<String, _>("cidr"),
            ) {
                peer_map.entry(cid).or_default().push(cidr);
            }
        }
        let rows = sqlx::query(
            "SELECT id, project_id, name, description, peer_address, peer_id, route_mode, mtu,
                    initiator, auth_mode, dpd_action, dpd_interval, dpd_timeout, status,
                    admin_state_up, vpnservice_id, ipsecpolicy_id, ikepolicy_id,
                    local_ep_group_id, peer_ep_group_id, local_id
             FROM ipsec_site_connections",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            let peer_cidrs = peer_map.remove(&id).unwrap_or_default();
            out.push(json!({
                "id": id,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                "peer_address": r.try_get::<String, _>("peer_address")?,
                "peer_id": r.try_get::<String, _>("peer_id")?,
                "peer_cidrs": peer_cidrs,
                "route_mode": r.try_get::<String, _>("route_mode")?,
                "mtu": r.try_get::<i32, _>("mtu")?,
                "initiator": r.try_get::<String, _>("initiator")?,
                "auth_mode": r.try_get::<String, _>("auth_mode")?,
                "dpd": {
                    "action": r.try_get::<String, _>("dpd_action")?,
                    "interval": r.try_get::<i32, _>("dpd_interval")?,
                    "timeout": r.try_get::<i32, _>("dpd_timeout")?
                },
                "status": r.try_get::<String, _>("status")?,
                "admin_state_up": r.try_get::<Option<i8>, _>("admin_state_up")?.unwrap_or(1) != 0,
                "vpnservice_id": r.try_get::<String, _>("vpnservice_id")?,
                "ipsecpolicy_id": r.try_get::<String, _>("ipsecpolicy_id")?,
                "ikepolicy_id": r.try_get::<String, _>("ikepolicy_id")?,
                "local_ep_group_id": r.try_get::<Option<String>, _>("local_ep_group_id")?,
                "peer_ep_group_id": r.try_get::<Option<String>, _>("peer_ep_group_id")?,
                "local_id": r.try_get::<Option<String>, _>("local_id")?
            }));
        }
        Ok(out)
    }

    pub async fn get_ipsec_site_connection(&self, id: &str) -> Result<Value, DbError> {
        self.list_ipsec_site_connections()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("IPSecSiteConnection {id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_ipsec_site_connection(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        peer_address: &str,
        peer_id: &str,
        psk: &str,
        vpnservice_id: &str,
        ipsecpolicy_id: &str,
        ikepolicy_id: &str,
        local_ep_group_id: Option<&str>,
        peer_ep_group_id: Option<&str>,
        mtu: i32,
        initiator: &str,
        admin_state_up: bool,
        local_id: Option<&str>,
        dpd_action: &str,
        dpd_interval: i32,
        dpd_timeout: i32,
        peer_cidrs: &[String],
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO ipsec_site_connections
             (project_id, id, name, description, peer_address, peer_id, local_id, route_mode, mtu,
              initiator, auth_mode, psk, dpd_action, dpd_interval, dpd_timeout, status,
              admin_state_up, vpnservice_id, ipsecpolicy_id, ikepolicy_id, local_ep_group_id, peer_ep_group_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, 'static', ?, ?, 'psk', ?, ?, ?, ?, 'PENDING_CREATE', ?, ?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(description)
        .bind(peer_address)
        .bind(peer_id)
        .bind(local_id)
        .bind(mtu)
        .bind(initiator)
        .bind(psk)
        .bind(dpd_action)
        .bind(dpd_interval)
        .bind(dpd_timeout)
        .bind(if admin_state_up { 1i8 } else { 0i8 })
        .bind(vpnservice_id)
        .bind(ipsecpolicy_id)
        .bind(ikepolicy_id)
        .bind(local_ep_group_id)
        .bind(peer_ep_group_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        for cidr in peer_cidrs {
            sqlx::query::<MySql>(
                "INSERT IGNORE INTO ipsecpeercidrs (cidr, ipsec_site_connection_id) VALUES (?, ?)",
            )
            .bind(cidr)
            .bind(&id)
            .execute(&self.pool)
            .await?;
        }
        self.get_ipsec_site_connection(&id).await
    }

    pub async fn update_ipsec_site_connection(
        &self,
        id: &str,
        patch: &Value,
    ) -> Result<Value, DbError> {
        let cur = self.get_ipsec_site_connection(id).await?;
        let dpd_obj = patch.get("dpd").and_then(Value::as_object);
        let cur_dpd = cur.get("dpd").and_then(Value::as_object);
        let dpd_action = dpd_obj
            .and_then(|d| d.get("action").and_then(Value::as_str))
            .or_else(|| cur_dpd.and_then(|d| d.get("action").and_then(Value::as_str)))
            .unwrap_or("hold");
        let dpd_interval = dpd_obj
            .and_then(|d| d.get("interval").and_then(Value::as_i64))
            .or_else(|| cur_dpd.and_then(|d| d.get("interval").and_then(Value::as_i64)))
            .unwrap_or(30) as i32;
        let dpd_timeout = dpd_obj
            .and_then(|d| d.get("timeout").and_then(Value::as_i64))
            .or_else(|| cur_dpd.and_then(|d| d.get("timeout").and_then(Value::as_i64)))
            .unwrap_or(120) as i32;
        let local_id = if patch.get("local_id").is_some() {
            patch.get("local_id").and_then(Value::as_str)
        } else {
            cur.get("local_id").and_then(Value::as_str)
        };
        let local_ep = if patch.get("local_ep_group_id").is_some() {
            patch.get("local_ep_group_id").and_then(Value::as_str)
        } else {
            cur.get("local_ep_group_id").and_then(Value::as_str)
        };
        let peer_ep = if patch.get("peer_ep_group_id").is_some() {
            patch.get("peer_ep_group_id").and_then(Value::as_str)
        } else {
            cur.get("peer_ep_group_id").and_then(Value::as_str)
        };
        sqlx::query::<MySql>(
            "UPDATE ipsec_site_connections
             SET name = ?, description = ?, peer_address = ?, peer_id = ?, local_id = ?,
                 mtu = ?, initiator = ?, psk = COALESCE(?, psk),
                 dpd_action = ?, dpd_interval = ?, dpd_timeout = ?,
                 local_ep_group_id = ?, peer_ep_group_id = ?, admin_state_up = ?
             WHERE id = ?",
        )
        .bind(patch["name"].as_str().unwrap_or(cur["name"].as_str().unwrap_or_default()))
        .bind(patch["description"].as_str().unwrap_or(cur["description"].as_str().unwrap_or_default()))
        .bind(patch["peer_address"].as_str().unwrap_or(cur["peer_address"].as_str().unwrap_or_default()))
        .bind(patch["peer_id"].as_str().unwrap_or(cur["peer_id"].as_str().unwrap_or_default()))
        .bind(local_id)
        .bind(patch["mtu"].as_i64().unwrap_or(cur["mtu"].as_i64().unwrap_or(1500)) as i32)
        .bind(patch["initiator"].as_str().unwrap_or(cur["initiator"].as_str().unwrap_or("bi-directional")))
        .bind(patch["psk"].as_str())
        .bind(dpd_action)
        .bind(dpd_interval)
        .bind(dpd_timeout)
        .bind(local_ep)
        .bind(peer_ep)
        .bind(if patch["admin_state_up"].as_bool().unwrap_or(cur["admin_state_up"].as_bool().unwrap_or(true)) { 1i8 } else { 0i8 })
        .bind(id)
        .execute(&self.pool)
        .await?;
        if let Some(new_cidrs_val) = patch.get("peer_cidrs").and_then(Value::as_array) {
            sqlx::query::<MySql>("DELETE FROM ipsecpeercidrs WHERE ipsec_site_connection_id = ?")
                .bind(id)
                .execute(&self.pool)
                .await?;
            for c in new_cidrs_val.iter().filter_map(Value::as_str) {
                sqlx::query::<MySql>(
                    "INSERT IGNORE INTO ipsecpeercidrs (cidr, ipsec_site_connection_id) VALUES (?, ?)",
                )
                .bind(c)
                .bind(id)
                .execute(&self.pool)
                .await?;
            }
        }
        self.get_ipsec_site_connection(id).await
    }

    pub async fn delete_ipsec_site_connection(&self, id: &str) -> Result<(), DbError> {
        let _ = sqlx::query::<MySql>(
            "DELETE FROM ipsecpeercidrs WHERE ipsec_site_connection_id = ?",
        )
        .bind(id)
        .execute(&self.pool)
        .await;
        let res = sqlx::query::<MySql>("DELETE FROM ipsec_site_connections WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("IPSecSiteConnection {id}")));
        }
        Ok(())
    }

    pub async fn list_vpn_endpoint_groups(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, project_id, name, description, endpoint_type FROM vpn_endpoint_groups",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            let ep_rows = sqlx::query("SELECT endpoint FROM vpn_endpoints WHERE endpoint_group_id = ?")
                .bind(&id)
                .fetch_all(&self.pool)
                .await
                .unwrap_or_default();
            let eps: Vec<String> = ep_rows
                .into_iter()
                .filter_map(|x| x.try_get("endpoint").ok())
                .collect();
            out.push(json!({
                "id": id,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                "type": r.try_get::<String, _>("endpoint_type")?,
                "endpoints": eps
            }));
        }
        Ok(out)
    }

    pub async fn get_vpn_endpoint_group(&self, id: &str) -> Result<Value, DbError> {
        self.list_vpn_endpoint_groups()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("EndpointGroup {id}")))
    }

    pub async fn create_vpn_endpoint_group(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        endpoint_type: &str,
        endpoints: &[String],
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO vpn_endpoint_groups (project_id, id, name, description, endpoint_type) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(description)
        .bind(endpoint_type)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        for ep in endpoints {
            let _ = sqlx::query::<MySql>(
                "INSERT INTO vpn_endpoints (endpoint, endpoint_group_id) VALUES (?, ?)",
            )
            .bind(ep)
            .bind(&id)
            .execute(&self.pool)
            .await;
        }
        self.get_vpn_endpoint_group(&id).await
    }

    pub async fn update_vpn_endpoint_group(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
    ) -> Result<Value, DbError> {
        let cur = self.get_vpn_endpoint_group(id).await?;
        sqlx::query::<MySql>(
            "UPDATE vpn_endpoint_groups SET name = ?, description = ? WHERE id = ?",
        )
        .bind(name.unwrap_or(cur["name"].as_str().unwrap_or_default()))
        .bind(description.unwrap_or(cur["description"].as_str().unwrap_or_default()))
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.get_vpn_endpoint_group(id).await
    }

    pub async fn delete_vpn_endpoint_group(&self, id: &str) -> Result<(), DbError> {
        let in_use: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ipsec_site_connections
             WHERE local_ep_group_id = ? OR peer_ep_group_id = ?",
        )
        .bind(id)
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        if in_use > 0 {
            return Err(DbError::Conflict(format!(
                "EndpointGroup {id} is still in use by one or more IPSec site connections"
            )));
        }
        sqlx::query::<MySql>("DELETE FROM vpn_endpoints WHERE endpoint_group_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        let res = sqlx::query::<MySql>("DELETE FROM vpn_endpoint_groups WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("EndpointGroup {id}")));
        }
        Ok(())
    }

    // --- Advanced Neutron Extensions: Local IPs, NDP Proxies, Conntrack Helpers, Logs, Metering, BGP, FWaaS, Segment Ranges ---

    pub async fn list_local_ips(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, project_id, name, network_id, local_port_id, local_ip_address, ip_mode FROM local_ips",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "network_id": r.try_get::<String, _>("network_id")?,
                "local_port_id": r.try_get::<String, _>("local_port_id")?,
                "local_ip_address": r.try_get::<String, _>("local_ip_address")?,
                "ip_mode": r.try_get::<String, _>("ip_mode")?
            }));
        }
        Ok(out)
    }

    pub async fn list_ndp_proxies(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, project_id, name, router_id, port_id, ip_address FROM ndp_proxies",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "router_id": r.try_get::<String, _>("router_id")?,
                "port_id": r.try_get::<String, _>("port_id")?,
                "ip_address": r.try_get::<String, _>("ip_address")?
            }));
        }
        Ok(out)
    }

    pub async fn list_conntrack_helpers(&self, router_id: &str) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, router_id, protocol, port, helper FROM conntrack_helpers WHERE router_id = ?",
        )
        .bind(router_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "router_id": r.try_get::<String, _>("router_id")?,
                "protocol": r.try_get::<String, _>("protocol")?,
                "port": r.try_get::<i32, _>("port")?,
                "helper": r.try_get::<String, _>("helper")?
            }));
        }
        Ok(out)
    }

    pub async fn list_logs(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, project_id, name, resource_type, resource_id, target_id, event, enabled FROM logs",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "resource_type": r.try_get::<String, _>("resource_type")?,
                "resource_id": r.try_get::<Option<String>, _>("resource_id")?,
                "target_id": r.try_get::<Option<String>, _>("target_id")?,
                "event": r.try_get::<String, _>("event")?,
                "enabled": r.try_get::<Option<i8>, _>("enabled")?.unwrap_or(1) != 0
            }));
        }
        Ok(out)
    }

    pub async fn list_metering_labels(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query("SELECT id, project_id, name, description, shared FROM meteringlabels")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                "shared": r.try_get::<Option<i8>, _>("shared")?.unwrap_or(0) != 0
            }));
        }
        Ok(out)
    }

    pub async fn list_bgp_speakers(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, project_id, name, local_as, ip_version, advertise_floating_ip_host_routes, advertise_tenant_networks FROM bgp_speakers",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let peer_rows = sqlx::query("SELECT bgp_speaker_id, bgp_peer_id FROM bgp_speaker_peer_bindings")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut peers_by_spk: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
        for r in peer_rows {
            if let (Ok(sid), Ok(pid)) = (
                r.try_get::<String, _>("bgp_speaker_id"),
                r.try_get::<String, _>("bgp_peer_id"),
            ) {
                peers_by_spk.entry(sid).or_default().push(pid);
            }
        }
        let net_rows = sqlx::query("SELECT bgp_speaker_id, network_id FROM bgp_speaker_network_bindings")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut nets_by_spk: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
        for r in net_rows {
            if let (Ok(sid), Ok(nid)) = (
                r.try_get::<String, _>("bgp_speaker_id"),
                r.try_get::<String, _>("network_id"),
            ) {
                nets_by_spk.entry(sid).or_default().push(nid);
            }
        }
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            out.push(json!({
                "id": id,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "local_as": r.try_get::<i32, _>("local_as")?,
                "ip_version": r.try_get::<i32, _>("ip_version")?,
                "advertise_floating_ip_host_routes": r.try_get::<Option<i8>, _>("advertise_floating_ip_host_routes")?.unwrap_or(1) != 0,
                "advertise_tenant_networks": r.try_get::<Option<i8>, _>("advertise_tenant_networks")?.unwrap_or(1) != 0,
                "peers": peers_by_spk.remove(&id).unwrap_or_default(),
                "networks": nets_by_spk.remove(&id).unwrap_or_default()
            }));
        }
        Ok(out)
    }

    pub async fn list_bgp_peers(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query("SELECT id, project_id, name, peer_ip, remote_as, auth_type FROM bgp_peers")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "peer_ip": r.try_get::<String, _>("peer_ip")?,
                "remote_as": r.try_get::<i32, _>("remote_as")?,
                "auth_type": r.try_get::<String, _>("auth_type")?
            }));
        }
        Ok(out)
    }

    pub async fn list_network_segment_ranges(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, name, project_id, `default`, shared, network_type, physical_network, minimum, maximum
             FROM network_segment_ranges",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "tenant_id": pid,
                "project_id": pid,
                "default": r.try_get::<Option<i8>, _>("default")?.unwrap_or(0) != 0,
                "shared": r.try_get::<Option<i8>, _>("shared")?.unwrap_or(0) != 0,
                "network_type": r.try_get::<String, _>("network_type")?,
                "physical_network": r.try_get::<Option<String>, _>("physical_network")?,
                "minimum": r.try_get::<Option<i32>, _>("minimum")?,
                "maximum": r.try_get::<Option<i32>, _>("maximum")?
            }));
        }
        Ok(out)
    }

    pub async fn get_network_segment_range(&self, id: &str) -> Result<Value, DbError> {
        self.list_network_segment_ranges()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("NetworkSegmentRange {id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_network_segment_range(
        &self,
        project_id: &str,
        name: &str,
        shared: bool,
        network_type: &str,
        physical_network: Option<&str>,
        minimum: Option<i32>,
        maximum: Option<i32>,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("network_segment_ranges", "").await?;
        sqlx::query::<MySql>(
            "INSERT INTO network_segment_ranges
             (id, name, project_id, `default`, shared, network_type, physical_network, minimum, maximum, standard_attr_id)
             VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(name)
        .bind(project_id)
        .bind(if shared { 1i8 } else { 0i8 })
        .bind(network_type)
        .bind(physical_network)
        .bind(minimum)
        .bind(maximum)
        .bind(std_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_network_segment_range(&id).await
    }

    pub async fn update_network_segment_range(
        &self,
        id: &str,
        name: Option<&str>,
        minimum: Option<i32>,
        maximum: Option<i32>,
    ) -> Result<Value, DbError> {
        let cur = self.get_network_segment_range(id).await?;
        let n = name.unwrap_or(cur["name"].as_str().unwrap_or_default());
        let min_v = minimum.or_else(|| cur["minimum"].as_i64().map(|v| v as i32));
        let max_v = maximum.or_else(|| cur["maximum"].as_i64().map(|v| v as i32));
        sqlx::query::<MySql>(
            "UPDATE network_segment_ranges SET name = ?, minimum = ?, maximum = ? WHERE id = ?",
        )
        .bind(n)
        .bind(min_v)
        .bind(max_v)
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.get_network_segment_range(id).await
    }

    pub async fn delete_network_segment_range(&self, id: &str) -> Result<(), DbError> {
        let std_id = self.resolve_standard_attr_id("network_segment_ranges", id).await.ok();
        let res = sqlx::query::<MySql>("DELETE FROM network_segment_ranges WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("NetworkSegmentRange {id}")));
        }
        if let Some(sid) = std_id {
            let _ = self.delete_standard_attr(sid).await;
        }
        Ok(())
    }

    // --- Local IPs CRUD ---

    pub async fn get_local_ip(&self, id: &str) -> Result<Value, DbError> {
        self.list_local_ips()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("LocalIP {id}")))
    }

    pub async fn create_local_ip(
        &self,
        project_id: &str,
        name: &str,
        network_id: &str,
        local_port_id: &str,
        local_ip_address: &str,
        ip_mode: &str,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("local_ips", "").await?;
        sqlx::query::<MySql>(
            "INSERT INTO local_ips (id, project_id, name, network_id, local_port_id, local_ip_address, ip_mode, standard_attr_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(project_id)
        .bind(name)
        .bind(network_id)
        .bind(local_port_id)
        .bind(local_ip_address)
        .bind(ip_mode)
        .bind(std_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_local_ip(&id).await
    }

    pub async fn update_local_ip(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
    ) -> Result<Value, DbError> {
        let cur = self.get_local_ip(id).await?;
        sqlx::query::<MySql>("UPDATE local_ips SET name = ? WHERE id = ?")
            .bind(name.unwrap_or(cur["name"].as_str().unwrap_or_default()))
            .bind(id)
            .execute(&self.pool)
            .await?;
        if let Ok(sid) = self.resolve_standard_attr_id("local_ips", id).await {
            let _ = self.bump_standard_attr(sid, description).await;
        }
        self.get_local_ip(id).await
    }

    pub async fn delete_local_ip(&self, id: &str) -> Result<(), DbError> {
        let std_id = self.resolve_standard_attr_id("local_ips", id).await.ok();
        let _ = sqlx::query::<MySql>("DELETE FROM local_ip_associations WHERE local_ip_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await;
        let res = sqlx::query::<MySql>("DELETE FROM local_ips WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("LocalIP {id}")));
        }
        if let Some(sid) = std_id {
            let _ = self.delete_standard_attr(sid).await;
        }
        Ok(())
    }

    // --- Local IP Port Associations ---

    pub async fn list_local_ip_associations(&self, local_ip_id: &str) -> Result<Vec<Value>, DbError> {
        let lip = self.get_local_ip(local_ip_id).await?;
        let local_ip_addr = lip["local_ip_address"].as_str().unwrap_or_default();
        let rows = sqlx::query(
            "SELECT a.local_ip_id, a.fixed_port_id, a.fixed_ip, b.host
             FROM local_ip_associations a
             LEFT JOIN ml2_port_bindings b ON b.port_id = a.fixed_port_id AND b.status = 'ACTIVE'
             WHERE a.local_ip_id = ?",
        )
        .bind(local_ip_id)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(json!({
                "local_ip_id": r.try_get::<String, _>("local_ip_id")?,
                "local_ip_address": local_ip_addr,
                "fixed_port_id": r.try_get::<String, _>("fixed_port_id")?,
                "fixed_ip": r.try_get::<String, _>("fixed_ip")?,
                "host": r.try_get::<Option<String>, _>("host")?.unwrap_or_default()
            }));
        }
        Ok(out)
    }

    pub async fn get_local_ip_association(
        &self,
        local_ip_id: &str,
        fixed_port_id: &str,
    ) -> Result<Value, DbError> {
        self.list_local_ip_associations(local_ip_id)
            .await?
            .into_iter()
            .find(|v| v["fixed_port_id"].as_str() == Some(fixed_port_id))
            .ok_or_else(|| DbError::NotFound(format!("LocalIPAssociation {local_ip_id}/{fixed_port_id}")))
    }

    pub async fn create_local_ip_association(
        &self,
        local_ip_id: &str,
        fixed_port_id: &str,
        fixed_ip: Option<&str>,
    ) -> Result<Value, DbError> {
        let _ = self.get_local_ip(local_ip_id).await?;
        let resolved_ip = match fixed_ip.filter(|s| !s.is_empty()) {
            Some(ip) => ip.to_string(),
            None => self
                .get_port(fixed_port_id)
                .await?
                .fixed_ips
                .first()
                .map(|f| f.ip_address.clone())
                .unwrap_or_default(),
        };
        sqlx::query::<MySql>(
            "INSERT INTO local_ip_associations (local_ip_id, fixed_port_id, fixed_ip)
             VALUES (?, ?, ?)",
        )
        .bind(local_ip_id)
        .bind(fixed_port_id)
        .bind(&resolved_ip)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_local_ip_association(local_ip_id, fixed_port_id).await
    }

    pub async fn delete_local_ip_association(
        &self,
        local_ip_id: &str,
        fixed_port_id: &str,
    ) -> Result<(), DbError> {
        let res = sqlx::query::<MySql>(
            "DELETE FROM local_ip_associations WHERE local_ip_id = ? AND fixed_port_id = ?",
        )
        .bind(local_ip_id)
        .bind(fixed_port_id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!(
                "LocalIPAssociation {local_ip_id}/{fixed_port_id}"
            )));
        }
        Ok(())
    }

    // --- NDP Proxies CRUD ---

    pub async fn get_ndp_proxy(&self, id: &str) -> Result<Value, DbError> {
        self.list_ndp_proxies()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("NDPProxy {id}")))
    }

    pub async fn create_ndp_proxy(
        &self,
        project_id: &str,
        name: &str,
        router_id: &str,
        port_id: &str,
        ip_address: &str,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("ndp_proxies", "").await?;
        sqlx::query::<MySql>(
            "INSERT INTO ndp_proxies (id, project_id, name, router_id, port_id, ip_address, standard_attr_id)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(project_id)
        .bind(name)
        .bind(router_id)
        .bind(port_id)
        .bind(ip_address)
        .bind(std_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_ndp_proxy(&id).await
    }

    pub async fn update_ndp_proxy(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
    ) -> Result<Value, DbError> {
        let cur = self.get_ndp_proxy(id).await?;
        sqlx::query::<MySql>("UPDATE ndp_proxies SET name = ? WHERE id = ?")
            .bind(name.unwrap_or(cur["name"].as_str().unwrap_or_default()))
            .bind(id)
            .execute(&self.pool)
            .await?;
        if let Ok(sid) = self.resolve_standard_attr_id("ndp_proxies", id).await {
            let _ = self.bump_standard_attr(sid, description).await;
        }
        self.get_ndp_proxy(id).await
    }

    pub async fn delete_ndp_proxy(&self, id: &str) -> Result<(), DbError> {
        let std_id = self.resolve_standard_attr_id("ndp_proxies", id).await.ok();
        let res = sqlx::query::<MySql>("DELETE FROM ndp_proxies WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("NDPProxy {id}")));
        }
        if let Some(sid) = std_id {
            let _ = self.delete_standard_attr(sid).await;
        }
        Ok(())
    }

    // --- Network Logs CRUD ---

    pub async fn get_log(&self, id: &str) -> Result<Value, DbError> {
        self.list_logs()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("Log {id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_log(
        &self,
        project_id: &str,
        name: &str,
        resource_type: &str,
        resource_id: Option<&str>,
        target_id: Option<&str>,
        event: &str,
        enabled: bool,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("logs", "").await?;
        sqlx::query::<MySql>(
            "INSERT INTO logs (id, project_id, name, resource_type, resource_id, target_id, event, enabled, standard_attr_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(project_id)
        .bind(name)
        .bind(resource_type)
        .bind(resource_id)
        .bind(target_id)
        .bind(event)
        .bind(if enabled { 1i8 } else { 0i8 })
        .bind(std_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_log(&id).await
    }

    pub async fn update_log(
        &self,
        id: &str,
        name: Option<&str>,
        enabled: Option<bool>,
        description: Option<&str>,
    ) -> Result<Value, DbError> {
        let cur = self.get_log(id).await?;
        let n = name.unwrap_or(cur["name"].as_str().unwrap_or_default());
        let en = enabled.unwrap_or(cur["enabled"].as_bool().unwrap_or(true));
        sqlx::query::<MySql>("UPDATE logs SET name = ?, enabled = ? WHERE id = ?")
            .bind(n)
            .bind(if en { 1i8 } else { 0i8 })
            .bind(id)
            .execute(&self.pool)
            .await?;
        if let Ok(sid) = self.resolve_standard_attr_id("logs", id).await {
            let _ = self.bump_standard_attr(sid, description).await;
        }
        self.get_log(id).await
    }

    pub async fn delete_log(&self, id: &str) -> Result<(), DbError> {
        let std_id = self.resolve_standard_attr_id("logs", id).await.ok();
        let res = sqlx::query::<MySql>("DELETE FROM logs WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("Log {id}")));
        }
        if let Some(sid) = std_id {
            let _ = self.delete_standard_attr(sid).await;
        }
        Ok(())
    }

    // --- Metering Labels CRUD ---

    pub async fn get_metering_label(&self, id: &str) -> Result<Value, DbError> {
        self.list_metering_labels()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("MeteringLabel {id}")))
    }

    pub async fn create_metering_label(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        shared: bool,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO meteringlabels (id, project_id, name, description, shared) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(project_id)
        .bind(name)
        .bind(description)
        .bind(if shared { 1i8 } else { 0i8 })
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_metering_label(&id).await
    }

    pub async fn delete_metering_label(&self, id: &str) -> Result<(), DbError> {
        let _ = sqlx::query::<MySql>("DELETE FROM meteringlabelrules WHERE metering_label_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await;
        let res = sqlx::query::<MySql>("DELETE FROM meteringlabels WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("MeteringLabel {id}")));
        }
        Ok(())
    }

    // --- Metering Label Rules ---

    pub async fn list_metering_label_rules(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, metering_label_id, direction, remote_ip_prefix, excluded FROM meteringlabelrules",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "metering_label_id": r.try_get::<String, _>("metering_label_id")?,
                "direction": r.try_get::<String, _>("direction")?,
                "remote_ip_prefix": r.try_get::<String, _>("remote_ip_prefix")?,
                "excluded": r.try_get::<Option<i8>, _>("excluded")?.unwrap_or(0) != 0
            }));
        }
        Ok(out)
    }

    pub async fn get_metering_label_rule(&self, id: &str) -> Result<Value, DbError> {
        self.list_metering_label_rules()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("MeteringLabelRule {id}")))
    }

    pub async fn create_metering_label_rule(
        &self,
        metering_label_id: &str,
        direction: &str,
        remote_ip_prefix: &str,
        excluded: bool,
    ) -> Result<Value, DbError> {
        let _ = self.get_metering_label(metering_label_id).await?;
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO meteringlabelrules (id, metering_label_id, direction, remote_ip_prefix, excluded)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(metering_label_id)
        .bind(direction)
        .bind(remote_ip_prefix)
        .bind(if excluded { 1i8 } else { 0i8 })
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_metering_label_rule(&id).await
    }

    pub async fn delete_metering_label_rule(&self, id: &str) -> Result<(), DbError> {
        let res = sqlx::query::<MySql>("DELETE FROM meteringlabelrules WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("MeteringLabelRule {id}")));
        }
        Ok(())
    }

    // --- BGP Speakers & Peers CRUD ---

    pub async fn get_bgp_speaker(&self, id: &str) -> Result<Value, DbError> {
        self.list_bgp_speakers()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("BgpSpeaker {id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_bgp_speaker(
        &self,
        project_id: &str,
        name: &str,
        local_as: i32,
        ip_version: i32,
        advertise_floating_ip_host_routes: bool,
        advertise_tenant_networks: bool,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO bgp_speakers
             (id, project_id, name, local_as, ip_version, advertise_floating_ip_host_routes, advertise_tenant_networks)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(project_id)
        .bind(name)
        .bind(local_as)
        .bind(ip_version)
        .bind(if advertise_floating_ip_host_routes { 1i8 } else { 0i8 })
        .bind(if advertise_tenant_networks { 1i8 } else { 0i8 })
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_bgp_speaker(&id).await
    }

    pub async fn update_bgp_speaker(
        &self,
        id: &str,
        name: Option<&str>,
        advertise_floating_ip_host_routes: Option<bool>,
        advertise_tenant_networks: Option<bool>,
    ) -> Result<Value, DbError> {
        let cur = self.get_bgp_speaker(id).await?;
        let n = name.unwrap_or(cur["name"].as_str().unwrap_or_default());
        let af = advertise_floating_ip_host_routes
            .unwrap_or(cur["advertise_floating_ip_host_routes"].as_bool().unwrap_or(true));
        let at = advertise_tenant_networks
            .unwrap_or(cur["advertise_tenant_networks"].as_bool().unwrap_or(true));
        sqlx::query::<MySql>(
            "UPDATE bgp_speakers SET name = ?, advertise_floating_ip_host_routes = ?, advertise_tenant_networks = ? WHERE id = ?",
        )
        .bind(n)
        .bind(if af { 1i8 } else { 0i8 })
        .bind(if at { 1i8 } else { 0i8 })
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.get_bgp_speaker(id).await
    }

    pub async fn delete_bgp_speaker(&self, id: &str) -> Result<(), DbError> {
        let _ = sqlx::query::<MySql>("DELETE FROM bgp_speaker_peer_bindings WHERE bgp_speaker_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await;
        let _ = sqlx::query::<MySql>("DELETE FROM bgp_speaker_network_bindings WHERE bgp_speaker_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await;
        let res = sqlx::query::<MySql>("DELETE FROM bgp_speakers WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("BgpSpeaker {id}")));
        }
        Ok(())
    }

    // --- BGP Speaker Member Actions ---

    pub async fn add_bgp_peer_to_speaker(
        &self,
        speaker_id: &str,
        peer_id: &str,
    ) -> Result<(), DbError> {
        let _ = self.get_bgp_speaker(speaker_id).await?;
        let _ = self.get_bgp_peer(peer_id).await?;
        sqlx::query::<MySql>(
            "INSERT IGNORE INTO bgp_speaker_peer_bindings (bgp_speaker_id, bgp_peer_id) VALUES (?, ?)",
        )
        .bind(speaker_id)
        .bind(peer_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(())
    }

    pub async fn remove_bgp_peer_from_speaker(
        &self,
        speaker_id: &str,
        peer_id: &str,
    ) -> Result<(), DbError> {
        let _ = self.get_bgp_speaker(speaker_id).await?;
        sqlx::query::<MySql>(
            "DELETE FROM bgp_speaker_peer_bindings WHERE bgp_speaker_id = ? AND bgp_peer_id = ?",
        )
        .bind(speaker_id)
        .bind(peer_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn add_gateway_network_to_speaker(
        &self,
        speaker_id: &str,
        network_id: &str,
    ) -> Result<(), DbError> {
        let spk = self.get_bgp_speaker(speaker_id).await?;
        let _ = self.get_network(network_id).await?;
        let ip_ver = spk["ip_version"].as_i64().unwrap_or(4) as i32;
        sqlx::query::<MySql>(
            "INSERT IGNORE INTO bgp_speaker_network_bindings (bgp_speaker_id, network_id, ip_version)
             VALUES (?, ?, ?)",
        )
        .bind(speaker_id)
        .bind(network_id)
        .bind(ip_ver)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(())
    }

    pub async fn remove_gateway_network_from_speaker(
        &self,
        speaker_id: &str,
        network_id: &str,
    ) -> Result<(), DbError> {
        let _ = self.get_bgp_speaker(speaker_id).await?;
        sqlx::query::<MySql>(
            "DELETE FROM bgp_speaker_network_bindings WHERE bgp_speaker_id = ? AND network_id = ?",
        )
        .bind(speaker_id)
        .bind(network_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_bgp_speaker_advertised_routes(&self, speaker_id: &str) -> Result<Vec<Value>, DbError> {
        let spk = self.get_bgp_speaker(speaker_id).await?;
        let adv_fip = spk["advertise_floating_ip_host_routes"].as_bool().unwrap_or(true);
        let adv_tenant = spk["advertise_tenant_networks"].as_bool().unwrap_or(true);
        let net_ids: Vec<String> = spk["networks"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        if net_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut routes = Vec::new();
        if adv_fip {
            for fip in self.list_floatingips().await.unwrap_or_default() {
                if net_ids.iter().any(|n| n == &fip.floating_network_id) {
                    let prefix = if fip.floating_ip_address.contains(':') { 128 } else { 32 };
                    routes.push(json!({
                        "destination": format!("{}/{prefix}", fip.floating_ip_address),
                        "next_hop": fip.fixed_ip_address.unwrap_or_else(|| fip.floating_ip_address.clone())
                    }));
                }
            }
        }
        if adv_tenant {
            let routers = self.list_routers().await.unwrap_or_default();
            let subnets = self.list_subnets().await.unwrap_or_default();
            for r in routers {
                let gw_net = r
                    .external_gateway_info
                    .as_ref()
                    .and_then(|g| g["network_id"].as_str());
                let gw_ip = r
                    .external_gateway_info
                    .as_ref()
                    .and_then(|g| g["external_fixed_ips"].as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|x| x["ip_address"].as_str())
                    .unwrap_or_default();
                if let Some(gn) = gw_net {
                    if net_ids.iter().any(|n| n == gn) && !gw_ip.is_empty() {
                        let rp_rows = sqlx::query("SELECT port_id FROM routerports WHERE router_id = ?")
                            .bind(&r.id)
                            .fetch_all(&self.pool)
                            .await
                            .unwrap_or_default();
                        for rp in rp_rows {
                            if let Ok(pid) = rp.try_get::<String, _>("port_id") {
                                if let Ok(port) = self.get_port(&pid).await {
                                    for fip in &port.fixed_ips {
                                        if let Some(sub) = subnets.iter().find(|s| s.id == fip.subnet_id) {
                                            routes.push(json!({
                                                "destination": sub.cidr,
                                                "next_hop": gw_ip
                                            }));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(routes)
    }

    pub async fn get_bgp_peer(&self, id: &str) -> Result<Value, DbError> {
        self.list_bgp_peers()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("BgpPeer {id}")))
    }

    pub async fn create_bgp_peer(
        &self,
        project_id: &str,
        name: &str,
        peer_ip: &str,
        remote_as: i32,
        auth_type: &str,
        password: Option<&str>,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO bgp_peers (id, project_id, name, peer_ip, remote_as, auth_type, password)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(project_id)
        .bind(name)
        .bind(peer_ip)
        .bind(remote_as)
        .bind(auth_type)
        .bind(password)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_bgp_peer(&id).await
    }

    pub async fn update_bgp_peer(
        &self,
        id: &str,
        name: Option<&str>,
        password: Option<&str>,
    ) -> Result<Value, DbError> {
        let cur = self.get_bgp_peer(id).await?;
        let n = name.unwrap_or(cur["name"].as_str().unwrap_or_default());
        sqlx::query::<MySql>("UPDATE bgp_peers SET name = ?, password = COALESCE(?, password) WHERE id = ?")
            .bind(n)
            .bind(password)
            .bind(id)
            .execute(&self.pool)
            .await?;
        self.get_bgp_peer(id).await
    }

    pub async fn delete_bgp_peer(&self, id: &str) -> Result<(), DbError> {
        let in_use: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM bgp_speaker_peer_bindings WHERE bgp_peer_id = ?",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        if in_use > 0 {
            return Err(DbError::Conflict(format!(
                "BgpPeer {id} is still associated with one or more BGP speakers"
            )));
        }
        let res = sqlx::query::<MySql>("DELETE FROM bgp_peers WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("BgpPeer {id}")));
        }
        Ok(())
    }

    // --- FWaaS v2: Firewall Groups, Policies, Rules ---

    pub async fn list_firewall_groups(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, project_id, name, description, ingress_firewall_policy_id,
                    egress_firewall_policy_id, admin_state_up, status, shared
             FROM firewall_groups_v2",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                "ingress_firewall_policy_id": r.try_get::<Option<String>, _>("ingress_firewall_policy_id")?,
                "egress_firewall_policy_id": r.try_get::<Option<String>, _>("egress_firewall_policy_id")?,
                "admin_state_up": r.try_get::<Option<i8>, _>("admin_state_up")?.unwrap_or(1) != 0,
                "status": r.try_get::<Option<String>, _>("status")?.unwrap_or_else(|| "ACTIVE".into()),
                "shared": r.try_get::<Option<i8>, _>("shared")?.unwrap_or(0) != 0,
                "ports": []
            }));
        }
        Ok(out)
    }

    pub async fn get_firewall_group(&self, id: &str) -> Result<Value, DbError> {
        self.list_firewall_groups()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("FirewallGroup {id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_firewall_group(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        ingress_policy_id: Option<&str>,
        egress_policy_id: Option<&str>,
        admin_state_up: bool,
        shared: bool,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO firewall_groups_v2
             (id, project_id, name, description, ingress_firewall_policy_id, egress_firewall_policy_id, admin_state_up, status, shared)
             VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)",
        )
        .bind(&id)
        .bind(project_id)
        .bind(name)
        .bind(description)
        .bind(ingress_policy_id)
        .bind(egress_policy_id)
        .bind(if admin_state_up { 1i8 } else { 0i8 })
        .bind(if shared { 1i8 } else { 0i8 })
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_firewall_group(&id).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_firewall_group(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        ingress_policy_id: Option<Option<&str>>,
        egress_policy_id: Option<Option<&str>>,
        admin_state_up: Option<bool>,
        shared: Option<bool>,
    ) -> Result<Value, DbError> {
        let cur = self.get_firewall_group(id).await?;
        let ing = match ingress_policy_id {
            Some(v) => v.map(String::from),
            None => cur["ingress_firewall_policy_id"].as_str().map(String::from),
        };
        let egr = match egress_policy_id {
            Some(v) => v.map(String::from),
            None => cur["egress_firewall_policy_id"].as_str().map(String::from),
        };
        sqlx::query::<MySql>(
            "UPDATE firewall_groups_v2
             SET name = ?, description = ?, ingress_firewall_policy_id = ?, egress_firewall_policy_id = ?, admin_state_up = ?, shared = ?
             WHERE id = ?",
        )
        .bind(name.unwrap_or(cur["name"].as_str().unwrap_or_default()))
        .bind(description.unwrap_or(cur["description"].as_str().unwrap_or_default()))
        .bind(ing.as_deref())
        .bind(egr.as_deref())
        .bind(if admin_state_up.unwrap_or(cur["admin_state_up"].as_bool().unwrap_or(true)) { 1i8 } else { 0i8 })
        .bind(if shared.unwrap_or(cur["shared"].as_bool().unwrap_or(false)) { 1i8 } else { 0i8 })
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.get_firewall_group(id).await
    }

    pub async fn delete_firewall_group(&self, id: &str) -> Result<(), DbError> {
        let res = sqlx::query::<MySql>("DELETE FROM firewall_groups_v2 WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("FirewallGroup {id}")));
        }
        Ok(())
    }

    pub async fn list_firewall_policies(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, project_id, name, description, shared, audited FROM firewall_policies_v2",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pol_id: String = r.try_get("id")?;
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            let rule_rows = sqlx::query(
                "SELECT firewall_rule_id FROM firewall_policy_rule_associations_v2
                 WHERE firewall_policy_id = ? ORDER BY COALESCE(position, 999999), firewall_rule_id",
            )
            .bind(&pol_id)
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
            let rule_ids: Vec<String> = rule_rows
                .into_iter()
                .filter_map(|rr| rr.try_get::<String, _>("firewall_rule_id").ok())
                .collect();
            out.push(json!({
                "id": pol_id,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                "shared": r.try_get::<Option<i8>, _>("shared")?.unwrap_or(0) != 0,
                "audited": r.try_get::<Option<i8>, _>("audited")?.unwrap_or(0) != 0,
                "firewall_rules": rule_ids
            }));
        }
        Ok(out)
    }

    pub async fn insert_firewall_policy_rule(
        &self,
        policy_id: &str,
        rule_id: &str,
        insert_before: Option<&str>,
        insert_after: Option<&str>,
    ) -> Result<Value, DbError> {
        let pol = self.get_firewall_policy(policy_id).await?;
        let _ = self.get_firewall_rule(rule_id).await?;
        let mut current: Vec<String> = pol["firewall_rules"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(ToString::to_string))
                    .filter(|x| x != rule_id)
                    .collect()
            })
            .unwrap_or_default();
        if let Some(before) = insert_before.filter(|s| !s.is_empty())
            && let Some(pos) = current.iter().position(|x| x == before)
        {
            current.insert(pos, rule_id.to_string());
        } else if let Some(after) = insert_after.filter(|s| !s.is_empty())
            && let Some(pos) = current.iter().position(|x| x == after)
        {
            current.insert(pos + 1, rule_id.to_string());
        } else {
            current.insert(0, rule_id.to_string());
        }
        sqlx::query::<MySql>(
            "DELETE FROM firewall_policy_rule_associations_v2 WHERE firewall_policy_id = ?",
        )
        .bind(policy_id)
        .execute(&self.pool)
        .await?;
        for (idx, rid) in current.iter().enumerate() {
            sqlx::query::<MySql>(
                "INSERT INTO firewall_policy_rule_associations_v2 (firewall_policy_id, firewall_rule_id, position)
                 VALUES (?, ?, ?)",
            )
            .bind(policy_id)
            .bind(rid)
            .bind((idx + 1) as i32)
            .execute(&self.pool)
            .await?;
        }
        sqlx::query::<MySql>("UPDATE firewall_policies_v2 SET audited = 0 WHERE id = ?")
            .bind(policy_id)
            .execute(&self.pool)
            .await?;
        self.get_firewall_policy(policy_id).await
    }

    pub async fn remove_firewall_policy_rule(
        &self,
        policy_id: &str,
        rule_id: &str,
    ) -> Result<Value, DbError> {
        let _ = self.get_firewall_policy(policy_id).await?;
        let res = sqlx::query::<MySql>(
            "DELETE FROM firewall_policy_rule_associations_v2 WHERE firewall_policy_id = ? AND firewall_rule_id = ?",
        )
        .bind(policy_id)
        .bind(rule_id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::BadRequest(format!(
                "FirewallRule {rule_id} is not associated with FirewallPolicy {policy_id}"
            )));
        }
        sqlx::query::<MySql>("UPDATE firewall_policies_v2 SET audited = 0 WHERE id = ?")
            .bind(policy_id)
            .execute(&self.pool)
            .await?;
        self.get_firewall_policy(policy_id).await
    }

    pub async fn get_firewall_policy(&self, id: &str) -> Result<Value, DbError> {
        self.list_firewall_policies()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("FirewallPolicy {id}")))
    }

    pub async fn create_firewall_policy(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        shared: bool,
        audited: bool,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO firewall_policies_v2 (id, project_id, name, description, shared, audited)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(project_id)
        .bind(name)
        .bind(description)
        .bind(if shared { 1i8 } else { 0i8 })
        .bind(if audited { 1i8 } else { 0i8 })
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_firewall_policy(&id).await
    }

    pub async fn update_firewall_policy(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        shared: Option<bool>,
        audited: Option<bool>,
    ) -> Result<Value, DbError> {
        let cur = self.get_firewall_policy(id).await?;
        sqlx::query::<MySql>(
            "UPDATE firewall_policies_v2 SET name = ?, description = ?, shared = ?, audited = ? WHERE id = ?",
        )
        .bind(name.unwrap_or(cur["name"].as_str().unwrap_or_default()))
        .bind(description.unwrap_or(cur["description"].as_str().unwrap_or_default()))
        .bind(if shared.unwrap_or(cur["shared"].as_bool().unwrap_or(false)) { 1i8 } else { 0i8 })
        .bind(if audited.unwrap_or(cur["audited"].as_bool().unwrap_or(false)) { 1i8 } else { 0i8 })
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.get_firewall_policy(id).await
    }

    pub async fn delete_firewall_policy(&self, id: &str) -> Result<(), DbError> {
        let in_use: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM firewall_groups_v2
             WHERE ingress_firewall_policy_id = ? OR egress_firewall_policy_id = ?",
        )
        .bind(id)
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        if in_use > 0 {
            return Err(DbError::Conflict(format!(
                "FirewallPolicy {id} is still in use by one or more firewall groups"
            )));
        }
        sqlx::query::<MySql>(
            "DELETE FROM firewall_policy_rule_associations_v2 WHERE firewall_policy_id = ?",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        let res = sqlx::query::<MySql>("DELETE FROM firewall_policies_v2 WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("FirewallPolicy {id}")));
        }
        Ok(())
    }

    pub async fn list_firewall_rules(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, project_id, name, description, protocol, ip_version,
                    source_ip_address, destination_ip_address,
                    source_port_range_min, source_port_range_max,
                    destination_port_range_min, destination_port_range_max,
                    action, enabled, shared
             FROM firewall_rules_v2",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                "protocol": r.try_get::<Option<String>, _>("protocol")?,
                "ip_version": r.try_get::<Option<i32>, _>("ip_version")?.unwrap_or(4),
                "source_ip_address": r.try_get::<Option<String>, _>("source_ip_address")?,
                "destination_ip_address": r.try_get::<Option<String>, _>("destination_ip_address")?,
                "source_port": r.try_get::<Option<i32>, _>("source_port_range_min")?.map(|p| p.to_string()),
                "destination_port": r.try_get::<Option<i32>, _>("destination_port_range_min")?.map(|p| p.to_string()),
                "action": r.try_get::<Option<String>, _>("action")?.unwrap_or_else(|| "deny".into()),
                "enabled": r.try_get::<Option<i8>, _>("enabled")?.unwrap_or(1) != 0,
                "shared": r.try_get::<Option<i8>, _>("shared")?.unwrap_or(0) != 0
            }));
        }
        Ok(out)
    }

    pub async fn get_firewall_rule(&self, id: &str) -> Result<Value, DbError> {
        self.list_firewall_rules()
            .await?
            .into_iter()
            .find(|v| v["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("FirewallRule {id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_firewall_rule(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        protocol: Option<&str>,
        ip_version: i32,
        source_ip_address: Option<&str>,
        destination_ip_address: Option<&str>,
        action: &str,
        enabled: bool,
        shared: bool,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO firewall_rules_v2
             (id, project_id, name, description, protocol, ip_version, source_ip_address, destination_ip_address, action, enabled, shared)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(project_id)
        .bind(name)
        .bind(description)
        .bind(protocol)
        .bind(ip_version)
        .bind(source_ip_address)
        .bind(destination_ip_address)
        .bind(action)
        .bind(if enabled { 1i8 } else { 0i8 })
        .bind(if shared { 1i8 } else { 0i8 })
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_firewall_rule(&id).await
    }

    pub async fn update_firewall_rule(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        action: Option<&str>,
        enabled: Option<bool>,
        shared: Option<bool>,
    ) -> Result<Value, DbError> {
        let cur = self.get_firewall_rule(id).await?;
        sqlx::query::<MySql>(
            "UPDATE firewall_rules_v2 SET name = ?, description = ?, action = ?, enabled = ?, shared = ? WHERE id = ?",
        )
        .bind(name.unwrap_or(cur["name"].as_str().unwrap_or_default()))
        .bind(description.unwrap_or(cur["description"].as_str().unwrap_or_default()))
        .bind(action.unwrap_or(cur["action"].as_str().unwrap_or("deny")))
        .bind(if enabled.unwrap_or(cur["enabled"].as_bool().unwrap_or(true)) { 1i8 } else { 0i8 })
        .bind(if shared.unwrap_or(cur["shared"].as_bool().unwrap_or(false)) { 1i8 } else { 0i8 })
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.get_firewall_rule(id).await
    }

    pub async fn delete_firewall_rule(&self, id: &str) -> Result<(), DbError> {
        let in_use: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM firewall_policy_rule_associations_v2 WHERE firewall_rule_id = ?",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        if in_use > 0 {
            return Err(DbError::Conflict(format!(
                "FirewallRule {id} is still in use by one or more firewall policies"
            )));
        }
        let res = sqlx::query::<MySql>("DELETE FROM firewall_rules_v2 WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("FirewallRule {id}")));
        }
        Ok(())
    }
}
