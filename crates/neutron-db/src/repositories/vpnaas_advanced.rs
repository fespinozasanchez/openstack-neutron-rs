use crate::{
    error::{DbError, map_conflict},
    store::NeutronStore,
};
use serde_json::{Value, json};
use sqlx::{MySql, Row};
use uuid::Uuid;

impl NeutronStore {
    // --- VPNaaS: VPN Services, IKE Policies, IPSec Policies, Connections, Endpoint Groups ---

    pub async fn list_vpnservices(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, project_id, name, description, status, admin_state_up, subnet_id,
                    router_id, external_v4_ip, external_v6_ip, flavor_id
             FROM vpnservices",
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
                "status": r.try_get::<String, _>("status")?,
                "admin_state_up": r.try_get::<Option<i8>, _>("admin_state_up")?.unwrap_or(1) != 0,
                "subnet_id": r.try_get::<Option<String>, _>("subnet_id")?,
                "router_id": r.try_get::<String, _>("router_id")?,
                "external_v4_ip": r.try_get::<Option<String>, _>("external_v4_ip")?,
                "external_v6_ip": r.try_get::<Option<String>, _>("external_v6_ip")?,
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
        let res = sqlx::query::<MySql>("DELETE FROM vpnservices WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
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
                "auth_algorithm": r.try_get::<String, _>("auth_algorithm")?,
                "encryption_algorithm": r.try_get::<String, _>("encryption_algorithm")?,
                "phase1_negotiation_mode": r.try_get::<String, _>("phase1_negotiation_mode")?,
                "lifetime": {
                    "units": r.try_get::<String, _>("lifetime_units")?,
                    "value": r.try_get::<i32, _>("lifetime_value")?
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
        let res = sqlx::query::<MySql>("DELETE FROM ikepolicies WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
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
                "transform_protocol": r.try_get::<String, _>("transform_protocol")?,
                "auth_algorithm": r.try_get::<String, _>("auth_algorithm")?,
                "encryption_algorithm": r.try_get::<String, _>("encryption_algorithm")?,
                "encapsulation_mode": r.try_get::<String, _>("encapsulation_mode")?,
                "lifetime": {
                    "units": r.try_get::<String, _>("lifetime_units")?,
                    "value": r.try_get::<i32, _>("lifetime_value")?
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
        let res = sqlx::query::<MySql>("DELETE FROM ipsecpolicies WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("IPSecPolicy {id}")));
        }
        Ok(())
    }

    pub async fn list_ipsec_site_connections(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, project_id, name, description, peer_address, peer_id, route_mode, mtu,
                    initiator, auth_mode, dpd_action, dpd_interval, dpd_timeout, status,
                    admin_state_up, vpnservice_id, ipsecpolicy_id, ikepolicy_id,
                    local_ep_group_id, peer_ep_group_id, local_id
             FROM ipsec_site_connections",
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
                "peer_address": r.try_get::<String, _>("peer_address")?,
                "peer_id": r.try_get::<String, _>("peer_id")?,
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
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO ipsec_site_connections
             (project_id, id, name, description, peer_address, peer_id, route_mode, mtu,
              initiator, auth_mode, psk, dpd_action, dpd_interval, dpd_timeout, status,
              admin_state_up, vpnservice_id, ipsecpolicy_id, ikepolicy_id, local_ep_group_id, peer_ep_group_id)
             VALUES (?, ?, ?, ?, ?, ?, 'static', ?, ?, 'psk', ?, 'hold', 30, 120, 'ACTIVE', ?, ?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(description)
        .bind(peer_address)
        .bind(peer_id)
        .bind(mtu)
        .bind(initiator)
        .bind(psk)
        .bind(if admin_state_up { 1i8 } else { 0i8 })
        .bind(vpnservice_id)
        .bind(ipsecpolicy_id)
        .bind(ikepolicy_id)
        .bind(local_ep_group_id)
        .bind(peer_ep_group_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_ipsec_site_connection(&id).await
    }

    pub async fn update_ipsec_site_connection(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        mtu: Option<i32>,
        admin_state_up: Option<bool>,
    ) -> Result<Value, DbError> {
        let cur = self.get_ipsec_site_connection(id).await?;
        sqlx::query::<MySql>(
            "UPDATE ipsec_site_connections SET name = ?, description = ?, mtu = ?, admin_state_up = ? WHERE id = ?",
        )
        .bind(name.unwrap_or(cur["name"].as_str().unwrap_or_default()))
        .bind(description.unwrap_or(cur["description"].as_str().unwrap_or_default()))
        .bind(mtu.unwrap_or(cur["mtu"].as_i64().unwrap_or(1500) as i32))
        .bind(if admin_state_up.unwrap_or(cur["admin_state_up"].as_bool().unwrap_or(true)) { 1i8 } else { 0i8 })
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.get_ipsec_site_connection(id).await
    }

    pub async fn delete_ipsec_site_connection(&self, id: &str) -> Result<(), DbError> {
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
        let _ = sqlx::query::<MySql>("DELETE FROM vpn_endpoints WHERE endpoint_group_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await;
        let res = sqlx::query::<MySql>("DELETE FROM vpn_endpoint_groups WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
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
        .await
        .unwrap_or_default();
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
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "local_as": r.try_get::<i32, _>("local_as")?,
                "ip_version": r.try_get::<i32, _>("ip_version")?,
                "advertise_floating_ip_host_routes": r.try_get::<Option<i8>, _>("advertise_floating_ip_host_routes")?.unwrap_or(1) != 0,
                "advertise_tenant_networks": r.try_get::<Option<i8>, _>("advertise_tenant_networks")?.unwrap_or(1) != 0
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
        let res = sqlx::query::<MySql>("DELETE FROM meteringlabels WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("MeteringLabel {id}")));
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
        let res = sqlx::query::<MySql>("DELETE FROM bgp_speakers WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("BgpSpeaker {id}")));
        }
        Ok(())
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
        let res = sqlx::query::<MySql>("DELETE FROM bgp_peers WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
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
            let pid: String = r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default();
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "tenant_id": pid,
                "project_id": pid,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                "shared": r.try_get::<Option<i8>, _>("shared")?.unwrap_or(0) != 0,
                "audited": r.try_get::<Option<i8>, _>("audited")?.unwrap_or(0) != 0,
                "firewall_rules": []
            }));
        }
        Ok(out)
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
        let res = sqlx::query::<MySql>("DELETE FROM firewall_policies_v2 WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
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
        let res = sqlx::query::<MySql>("DELETE FROM firewall_rules_v2 WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("FirewallRule {id}")));
        }
        Ok(())
    }
}
