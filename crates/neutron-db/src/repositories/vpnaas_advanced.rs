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
}
