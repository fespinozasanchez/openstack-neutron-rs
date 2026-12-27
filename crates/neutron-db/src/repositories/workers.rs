//! Database repository methods supporting `neutron-rpc-server-rs`,
//! `neutron-ovn-maintenance-worker-rs`, and `neutron-periodic-worker-rs`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{MySql, Row};
use uuid::Uuid;

use crate::error::DbError;
use crate::store::NeutronStore;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub id: String,
    pub agent_type: String,
    pub binary: String,
    pub topic: String,
    pub host: String,
    pub availability_zone: Option<String>,
    pub admin_state_up: bool,
    pub heartbeat_timestamp: DateTime<Utc>,
    pub description: Option<String>,
    pub configurations: String,
    pub resource_versions: Option<String>,
    pub load: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashRingNode {
    pub node_uuid: String,
    pub group_name: String,
    pub hostname: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentHostMappingRow {
    pub segment_id: String,
    pub host: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSegmentRow {
    pub id: String,
    pub network_id: String,
    pub network_type: Option<String>,
    pub physical_network: Option<String>,
    pub segmentation_id: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintenanceSummary {
    pub networks_checked: usize,
    pub ports_checked: usize,
    pub routers_checked: usize,
    pub floatingips_checked: usize,
    pub segment_host_mappings_updated: usize,
    pub port_statuses_updated: usize,
    pub stale_hash_ring_removed: u64,
    pub inconsistencies: Vec<String>,
}

impl NeutronStore {
    // -------------------------------------------------------------------------
    // Agents (`q-reports-plugin` / AgentSchedulerDbMixin)
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_agent_state(
        &self,
        agent_type: &str,
        binary: &str,
        topic: &str,
        host: &str,
        availability_zone: Option<&str>,
        configurations: &Value,
        resource_versions: Option<&Value>,
        load: i32,
    ) -> Result<bool, DbError> {
        let cfg_str = serde_json::to_string(configurations).unwrap_or_else(|_| "{}".to_string());
        let rv_str = resource_versions.and_then(|v| serde_json::to_string(v).ok());

        let existing = sqlx::query(
            "SELECT id FROM agents WHERE agent_type = ? AND host = ? LIMIT 1",
        )
        .bind(agent_type)
        .bind(host)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(row) = existing {
            let id: String = row.try_get("id")?;
            sqlx::query::<MySql>(
                "UPDATE agents
                 SET `binary` = ?, topic = ?, availability_zone = COALESCE(?, availability_zone),
                     heartbeat_timestamp = UTC_TIMESTAMP(), configurations = ?,
                     resource_versions = ?, `load` = ?
                 WHERE id = ?",
            )
            .bind(binary)
            .bind(topic)
            .bind(availability_zone)
            .bind(&cfg_str)
            .bind(rv_str.as_deref())
            .bind(load)
            .bind(&id)
            .execute(&self.pool)
            .await?;
            Ok(false)
        } else {
            let id = Uuid::new_v4().to_string();
            sqlx::query::<MySql>(
                "INSERT INTO agents
                 (id, agent_type, `binary`, topic, host, availability_zone, admin_state_up,
                  created_at, started_at, heartbeat_timestamp, configurations, resource_versions, `load`)
                 VALUES (?, ?, ?, ?, ?, ?, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP(), ?, ?, ?)",
            )
            .bind(&id)
            .bind(agent_type)
            .bind(binary)
            .bind(topic)
            .bind(host)
            .bind(availability_zone)
            .bind(&cfg_str)
            .bind(rv_str.as_deref())
            .bind(load)
            .execute(&self.pool)
            .await?;
            Ok(true)
        }
    }

    pub async fn list_agent_records(&self) -> Result<Vec<AgentRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, agent_type, `binary`, topic, host, availability_zone, admin_state_up,
                    heartbeat_timestamp, description, configurations, resource_versions, `load`
             FROM agents ORDER BY agent_type, host",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(AgentRecord {
                id: r.try_get("id")?,
                agent_type: r.try_get("agent_type")?,
                binary: r.try_get("binary")?,
                topic: r.try_get("topic")?,
                host: r.try_get("host")?,
                availability_zone: r.try_get("availability_zone")?,
                admin_state_up: r.try_get::<i8, _>("admin_state_up")? != 0,
                heartbeat_timestamp: r.try_get("heartbeat_timestamp")?,
                description: r.try_get("description")?,
                configurations: r
                    .try_get::<Option<String>, _>("configurations")?
                    .unwrap_or_else(|| "{}".to_string()),
                resource_versions: r.try_get("resource_versions")?,
                load: r.try_get::<Option<i32>, _>("load")?.unwrap_or(0),
            });
        }
        Ok(out)
    }

    pub async fn delete_agent_record(&self, agent_id: &str) -> Result<bool, DbError> {
        let res = sqlx::query::<MySql>("DELETE FROM agents WHERE id = ?")
            .bind(agent_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn list_stale_agents(&self, down_time_secs: i64) -> Result<Vec<AgentRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, agent_type, `binary`, topic, host, availability_zone, admin_state_up,
                    heartbeat_timestamp, description, configurations, resource_versions, `load`
             FROM agents
             WHERE heartbeat_timestamp < DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? SECOND)
             ORDER BY heartbeat_timestamp ASC",
        )
        .bind(down_time_secs)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(AgentRecord {
                id: r.try_get("id")?,
                agent_type: r.try_get("agent_type")?,
                binary: r.try_get("binary")?,
                topic: r.try_get("topic")?,
                host: r.try_get("host")?,
                availability_zone: r.try_get("availability_zone")?,
                admin_state_up: r.try_get::<i8, _>("admin_state_up")? != 0,
                heartbeat_timestamp: r.try_get("heartbeat_timestamp")?,
                description: r.try_get("description")?,
                configurations: r
                    .try_get::<Option<String>, _>("configurations")?
                    .unwrap_or_else(|| "{}".to_string()),
                resource_versions: r.try_get("resource_versions")?,
                load: r.try_get::<Option<i32>, _>("load")?.unwrap_or(0),
            });
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // OVN Hash Ring (`HashRingHealthCheckPeriodics`)
    // -------------------------------------------------------------------------

    pub async fn register_hash_ring_node(
        &self,
        node_uuid: &str,
        group_name: &str,
        hostname: &str,
    ) -> Result<(), DbError> {
        sqlx::query::<MySql>(
            "INSERT INTO ovn_hash_ring (node_uuid, group_name, hostname, created_at, updated_at)
             VALUES (?, ?, ?, UTC_TIMESTAMP(), UTC_TIMESTAMP())
             ON DUPLICATE KEY UPDATE group_name = VALUES(group_name), hostname = VALUES(hostname), updated_at = UTC_TIMESTAMP()",
        )
        .bind(node_uuid)
        .bind(group_name)
        .bind(hostname)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn touch_hash_ring_node(&self, node_uuid: &str) -> Result<u64, DbError> {
        let res = sqlx::query::<MySql>(
            "UPDATE ovn_hash_ring SET updated_at = UTC_TIMESTAMP() WHERE node_uuid = ?",
        )
        .bind(node_uuid)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn remove_hash_ring_node(&self, node_uuid: &str) -> Result<u64, DbError> {
        let res = sqlx::query::<MySql>("DELETE FROM ovn_hash_ring WHERE node_uuid = ?")
            .bind(node_uuid)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    pub async fn cleanup_old_hash_ring_nodes(&self, cache_timeout_secs: i64) -> Result<u64, DbError> {
        let res = sqlx::query::<MySql>(
            "DELETE FROM ovn_hash_ring WHERE updated_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? SECOND)",
        )
        .bind(cache_timeout_secs)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn count_hash_ring_nodes_for_group(&self, group_name: &str) -> Result<i64, DbError> {
        let row = sqlx::query("SELECT COUNT(*) AS cnt FROM ovn_hash_ring WHERE group_name = ?")
            .bind(group_name)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get("cnt")?)
    }

    // -------------------------------------------------------------------------
    // SegmentHostMappings (`DBInconsistenciesPeriodics`)
    // -------------------------------------------------------------------------

    pub async fn list_network_segments(&self) -> Result<Vec<NetworkSegmentRow>, DbError> {
        let rows = sqlx::query(
            "SELECT id, network_id, network_type, physical_network, segmentation_id FROM networksegments",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(NetworkSegmentRow {
                id: r.try_get("id")?,
                network_id: r.try_get("network_id")?,
                network_type: r.try_get("network_type")?,
                physical_network: r.try_get("physical_network")?,
                segmentation_id: r.try_get("segmentation_id")?,
            });
        }
        Ok(out)
    }

    pub async fn list_segment_host_mappings(&self) -> Result<Vec<SegmentHostMappingRow>, DbError> {
        let rows = sqlx::query("SELECT segment_id, host FROM segmenthostmappings")
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(SegmentHostMappingRow {
                segment_id: r.try_get("segment_id")?,
                host: r.try_get("host")?,
            });
        }
        Ok(out)
    }

    pub async fn ensure_segment_host_mapping(
        &self,
        segment_id: &str,
        host: &str,
    ) -> Result<bool, DbError> {
        let res = sqlx::query::<MySql>(
            "INSERT IGNORE INTO segmenthostmappings (segment_id, host) VALUES (?, ?)",
        )
        .bind(segment_id)
        .bind(host)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    // -------------------------------------------------------------------------
    // Periodic worker maintenance (`DbQuotaNoLockDriver`, `L3_NAT_dbonly_mixin`)
    // -------------------------------------------------------------------------

    pub async fn cleanup_expired_quota_reservations(&self) -> Result<u64, DbError> {
        let res = sqlx::query::<MySql>(
            "DELETE FROM reservations WHERE expiration < UTC_TIMESTAMP()",
        )
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn list_network_ids(&self) -> Result<Vec<String>, DbError> {
        let rows = sqlx::query("SELECT id FROM networks")
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(r.try_get("id")?);
        }
        Ok(out)
    }

    pub async fn list_port_id_and_status(&self) -> Result<Vec<(String, String, String)>, DbError> {
        let rows = sqlx::query("SELECT id, network_id, status FROM ports")
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((
                r.try_get("id")?,
                r.try_get("network_id")?,
                r.try_get("status")?,
            ));
        }
        Ok(out)
    }

    pub async fn list_router_id_and_status(&self) -> Result<Vec<(String, String)>, DbError> {
        let rows = sqlx::query("SELECT id, status FROM routers")
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((r.try_get("id")?, r.try_get("status")?));
        }
        Ok(out)
    }

    pub async fn list_floatingip_id_and_status(&self) -> Result<Vec<(String, String)>, DbError> {
        let rows = sqlx::query("SELECT id, status FROM floatingips")
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((r.try_get("id")?, r.try_get("status")?));
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // ML2 RPC callbacks (`q-plugin`)
    // -------------------------------------------------------------------------

    pub async fn rpc_get_device_details(
        &self,
        device_id: &str,
    ) -> Result<Option<Value>, DbError> {
        let row = sqlx::query(
            "SELECT p.id, p.network_id, p.project_id, p.mac_address, p.admin_state_up,
                    p.status, p.device_owner, p.device_id,
                    b.host, b.vif_type, b.vnic_type, b.profile
             FROM ports p
             LEFT JOIN ml2_port_bindings b ON b.port_id = p.id
             WHERE p.id = ? OR p.id LIKE ? LIMIT 1",
        )
        .bind(device_id)
        .bind(format!("{device_id}%"))
        .fetch_optional(&self.pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };
        let port_id: String = r.try_get("id")?;
        let network_id: String = r.try_get("network_id")?;

        let ip_rows = sqlx::query(
            "SELECT subnet_id, ip_address FROM ipallocations WHERE port_id = ?",
        )
        .bind(&port_id)
        .fetch_all(&self.pool)
        .await?;
        let fixed_ips: Vec<Value> = ip_rows
            .into_iter()
            .filter_map(|ir| {
                Some(json!({
                    "subnet_id": ir.try_get::<String, _>("subnet_id").ok()?,
                    "ip_address": ir.try_get::<String, _>("ip_address").ok()?,
                }))
            })
            .collect();

        let sg_rows = sqlx::query(
            "SELECT security_group_id FROM securitygroupportbindings WHERE port_id = ?",
        )
        .bind(&port_id)
        .fetch_all(&self.pool)
        .await?;
        let security_groups: Vec<String> = sg_rows
            .into_iter()
            .filter_map(|sr| sr.try_get::<String, _>("security_group_id").ok())
            .collect();

        let seg_row = sqlx::query(
            "SELECT network_type, physical_network, segmentation_id
             FROM networksegments WHERE network_id = ? LIMIT 1",
        )
        .bind(&network_id)
        .fetch_optional(&self.pool)
        .await?;
        let (net_type, phys_net, seg_id) = match seg_row {
            Some(sr) => (
                sr.try_get::<Option<String>, _>("network_type")?,
                sr.try_get::<Option<String>, _>("physical_network")?,
                sr.try_get::<Option<i32>, _>("segmentation_id")?,
            ),
            None => (None, None, None),
        };

        let profile_val = r
            .try_get::<Option<String>, _>("profile")?
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .unwrap_or_else(|| json!({}));

        Ok(Some(json!({
            "device": device_id,
            "port_id": port_id,
            "network_id": network_id,
            "project_id": r.try_get::<Option<String>, _>("project_id")?,
            "mac_address": r.try_get::<String, _>("mac_address")?,
            "admin_state_up": r.try_get::<i8, _>("admin_state_up")? != 0,
            "status": r.try_get::<String, _>("status")?,
            "device_owner": r.try_get::<Option<String>, _>("device_owner")?,
            "device_id": r.try_get::<Option<String>, _>("device_id")?,
            "fixed_ips": fixed_ips,
            "security_groups": security_groups,
            "network_type": net_type,
            "physical_network": phys_net,
            "segmentation_id": seg_id,
            "host": r.try_get::<Option<String>, _>("host")?,
            "vif_type": r.try_get::<Option<String>, _>("vif_type")?,
            "vnic_type": r.try_get::<Option<String>, _>("vnic_type")?,
            "profile": profile_val,
        })))
    }

    pub async fn rpc_update_port_status(
        &self,
        device_id: &str,
        status: &str,
    ) -> Result<bool, DbError> {
        let res = sqlx::query::<MySql>(
            "UPDATE ports SET status = ? WHERE id = ? OR id LIKE ?",
        )
        .bind(status)
        .bind(device_id)
        .bind(format!("{device_id}%"))
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn rpc_get_ports_by_vnic_type_and_host(
        &self,
        vnic_type: &str,
        host: &str,
    ) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT p.id, p.network_id, p.mac_address, p.status, p.device_id, p.device_owner,
                    b.vif_type, b.vnic_type, b.host
             FROM ports p
             JOIN ml2_port_bindings b ON b.port_id = p.id
             WHERE b.vnic_type = ? AND b.host = ?",
        )
        .bind(vnic_type)
        .bind(host)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "network_id": r.try_get::<String, _>("network_id")?,
                "mac_address": r.try_get::<String, _>("mac_address")?,
                "status": r.try_get::<String, _>("status")?,
                "device_id": r.try_get::<Option<String>, _>("device_id")?,
                "device_owner": r.try_get::<Option<String>, _>("device_owner")?,
                "binding:vif_type": r.try_get::<Option<String>, _>("vif_type")?,
                "binding:vnic_type": r.try_get::<Option<String>, _>("vnic_type")?,
                "binding:host_id": r.try_get::<Option<String>, _>("host")?,
            }));
        }
        Ok(out)
    }

    pub async fn rpc_get_vpn_transit_network_details(
        &self,
        router_id: &str,
    ) -> Result<Option<Value>, DbError> {
        let Some(vpn_gw) = self.get_vpn_ext_gw_by_router_id(router_id).await? else {
            return Ok(None);
        };
        let Some(gw_id) = vpn_gw.gw_port_id.filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let Some(transit_id) = vpn_gw.transit_port_id.filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let gw_port = self.get_port(&gw_id).await?;
        let transit_port = self.get_port(&transit_id).await?;
        let net_row = sqlx::query(
            "SELECT id, name, project_id, admin_state_up, status, mtu FROM networks WHERE id = ? LIMIT 1",
        )
        .bind(&gw_port.network_id)
        .fetch_optional(&self.pool)
        .await?;
        let external_network = match net_row {
            Some(nr) => json!({
                "id": nr.try_get::<String, _>("id")?,
                "name": nr.try_get::<Option<String>, _>("name")?,
                "project_id": nr.try_get::<Option<String>, _>("project_id")?,
                "admin_state_up": nr.try_get::<i8, _>("admin_state_up")? != 0,
                "status": nr.try_get::<String, _>("status")?,
                "mtu": nr.try_get::<Option<i32>, _>("mtu")?,
            }),
            None => Value::Null,
        };
        let port_to_dict = |p: &crate::models::PortRecord| {
            json!({
                "id": p.id,
                "name": p.name,
                "project_id": p.project_id,
                "network_id": p.network_id,
                "mac_address": p.mac_address,
                "admin_state_up": p.admin_state_up,
                "status": p.status,
                "device_id": p.device_id,
                "device_owner": p.device_owner,
                "fixed_ips": p.fixed_ips.iter().map(|f| json!({
                    "subnet_id": f.subnet_id,
                    "ip_address": f.ip_address
                })).collect::<Vec<_>>(),
            })
        };
        Ok(Some(json!({
            "gw_port": port_to_dict(&gw_port),
            "transit_port": port_to_dict(&transit_port),
            "transit_gateway_ip": "169.254.0.1",
            "external_network": external_network,
        })))
    }

    // -------------------------------------------------------------------------
    // DHCP Plugin RPC callbacks (`q-dhcp-plugin`)
    // -------------------------------------------------------------------------

    pub async fn rpc_get_active_networks(
        &self,
        host: Option<&str>,
    ) -> Result<Vec<Value>, DbError> {
        let rows = if let Some(h) = host.filter(|s| !s.trim().is_empty()) {
            let bound = sqlx::query(
                "SELECT n.id, n.project_id, n.name, n.admin_state_up, n.status, n.mtu
                 FROM networks n
                 JOIN networkdhcpagentbindings b ON b.network_id = n.id
                 JOIN agents a ON a.id = b.dhcp_agent_id
                 WHERE a.host = ? AND a.admin_state_up = 1 AND n.admin_state_up = 1
                 ORDER BY n.id",
            )
            .bind(h)
            .fetch_all(&self.pool)
            .await?;
            if !bound.is_empty() {
                bound
            } else {
                let agent_up: Option<i8> = sqlx::query_scalar(
                    "SELECT admin_state_up FROM agents WHERE agent_type = 'DHCP agent' AND host = ? LIMIT 1",
                )
                .bind(h)
                .fetch_optional(&self.pool)
                .await?;
                if agent_up != Some(1) {
                    return Ok(Vec::new());
                }
                sqlx::query(
                    "SELECT id, project_id, name, admin_state_up, status, mtu
                     FROM networks WHERE admin_state_up = 1 ORDER BY id",
                )
                .fetch_all(&self.pool)
                .await?
            }
        } else {
            sqlx::query(
                "SELECT id, project_id, name, admin_state_up, status, mtu
                 FROM networks WHERE admin_state_up = 1 ORDER BY id",
            )
            .fetch_all(&self.pool)
            .await?
        };
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "project_id": r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "admin_state_up": r.try_get::<i8, _>("admin_state_up")? != 0,
                "status": r.try_get::<String, _>("status")?,
                "mtu": r.try_get::<Option<i32>, _>("mtu")?.unwrap_or(1442),
            }));
        }
        Ok(out)
    }

    pub async fn rpc_get_network_info(
        &self,
        network_id: &str,
        enable_dhcp: Option<bool>,
    ) -> Result<Option<Value>, DbError> {
        let net = match self.get_network(network_id).await {
            Ok(n) => n,
            Err(DbError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut subnets: Vec<Value> = self
            .list_subnets()
            .await?
            .into_iter()
            .filter(|s| s.network_id == network_id)
            .filter(|s| match enable_dhcp {
                Some(want) => s.enable_dhcp == want,
                None => true,
            })
            .filter_map(|s| serde_json::to_value(s).ok())
            .collect();
        subnets.sort_by(|a, b| {
            a["id"]
                .as_str()
                .unwrap_or("")
                .cmp(b["id"].as_str().unwrap_or(""))
        });
        let ports: Vec<Value> = self
            .list_ports()
            .await?
            .into_iter()
            .filter(|p| p.network_id == network_id)
            .filter_map(|p| serde_json::to_value(p).ok())
            .collect();
        let segments: Vec<Value> = net
            .segments
            .iter()
            .filter_map(|s| serde_json::to_value(s).ok())
            .collect();
        let mut ret = json!({
            "id": net.id,
            "project_id": net.project_id,
            "admin_state_up": net.admin_state_up,
            "mtu": net.mtu,
            "subnets": subnets,
            "non_local_subnets": [],
            "ports": ports,
        });
        if !segments.is_empty() {
            ret["segments"] = Value::Array(segments);
        }
        Ok(Some(ret))
    }

    pub async fn rpc_create_dhcp_port(
        &self,
        host: &str,
        port_req: &Value,
    ) -> Result<Option<Value>, DbError> {
        let req = port_req.get("port").unwrap_or(port_req);
        let network_id = req["network_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DbError::BadRequest("create_dhcp_port requires port.network_id".into()))?;
        let net = match self.get_network(network_id).await {
            Ok(n) => n,
            Err(DbError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let project_id = req["project_id"]
            .as_str()
            .or_else(|| req["tenant_id"].as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&net.project_id);
        let fixed_ips = req.get("fixed_ips").and_then(Value::as_array).map(Vec::as_slice);
        let created = self
            .create_port(
                project_id,
                network_id,
                req["name"].as_str().unwrap_or(""),
                req["description"].as_str().unwrap_or(""),
                req["mac_address"].as_str(),
                req["admin_state_up"].as_bool().unwrap_or(true),
                req["device_id"].as_str().unwrap_or(""),
                "network:dhcp",
                fixed_ips,
                Some(&[]),
                Some(false),
                Some(host),
                req["binding:vnic_type"].as_str(),
                req.get("binding:profile"),
                &[],
            )
            .await?;
        serde_json::to_value(created)
            .map(Some)
            .map_err(|e| DbError::BadRequest(e.to_string()))
    }

    pub async fn rpc_update_dhcp_port(
        &self,
        host: &str,
        port_id: &str,
        port_req: &Value,
    ) -> Result<Option<Value>, DbError> {
        let req = port_req.get("port").unwrap_or(port_req);
        let existing = match self.get_port(port_id).await {
            Ok(p) => p,
            Err(DbError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let updated = self
            .update_port(
                port_id,
                req["name"].as_str(),
                req["description"].as_str(),
                req["admin_state_up"].as_bool(),
                req["device_id"].as_str().or(Some(&existing.device_id)),
                Some("network:dhcp"),
                None,
                None,
                Some(host),
                req["binding:vnic_type"].as_str(),
                req.get("binding:profile"),
                None,
            )
            .await?;
        let updated = if let Some(fixed_ips) = req.get("fixed_ips").and_then(Value::as_array) {
            let mut tx = self.pool.begin().await?;
            sqlx::query::<MySql>("DELETE FROM ipallocations WHERE port_id = ?")
                .bind(port_id)
                .execute(&mut *tx)
                .await?;
            for entry in fixed_ips {
                let Some(subnet_id) = entry.get("subnet_id").and_then(Value::as_str) else {
                    continue;
                };
                let Some(ip_address) = entry.get("ip_address").and_then(Value::as_str) else {
                    continue;
                };
                sqlx::query::<MySql>(
                    "INSERT INTO ipallocations (port_id, ip_address, subnet_id, network_id) VALUES (?, ?, ?, ?)",
                )
                .bind(port_id)
                .bind(ip_address)
                .bind(subnet_id)
                .bind(&existing.network_id)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
            self.get_port(port_id).await?
        } else {
            updated
        };
        serde_json::to_value(updated)
            .map(Some)
            .map_err(|e| DbError::BadRequest(e.to_string()))
    }

    pub async fn rpc_release_dhcp_port(
        &self,
        network_id: &str,
        device_id: &str,
    ) -> Result<u64, DbError> {
        let rows = sqlx::query(
            "SELECT id FROM ports WHERE network_id = ? AND device_id = ? AND device_owner = 'network:dhcp'",
        )
        .bind(network_id)
        .bind(device_id)
        .fetch_all(&self.pool)
        .await?;
        let mut deleted = 0u64;
        for r in rows {
            let pid: String = r.try_get("id")?;
            if self.delete_port(&pid).await.is_ok() {
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    // -------------------------------------------------------------------------
    // L3 Plugin RPC callbacks (`q-l3-plugin`)
    // -------------------------------------------------------------------------

    pub async fn rpc_get_router_ids(&self, host: Option<&str>) -> Result<Vec<String>, DbError> {
        if let Some(h) = host.filter(|s| !s.trim().is_empty()) {
            let rows = sqlx::query(
                "SELECT b.router_id
                 FROM routerl3agentbindings b
                 JOIN agents a ON a.id = b.l3_agent_id
                 WHERE a.host = ? AND a.admin_state_up = 1
                 ORDER BY b.router_id",
            )
            .bind(h)
            .fetch_all(&self.pool)
            .await?;
            let mut ids = Vec::with_capacity(rows.len());
            for r in rows {
                ids.push(r.try_get("router_id")?);
            }
            // Exact 1:1 with neutron/api/rpc/handlers/l3_rpc.py: return empty list when host has zero bound routers.
            return Ok(ids);
        }
        let rows = sqlx::query("SELECT id FROM routers ORDER BY id")
            .fetch_all(&self.pool)
            .await?;
        let mut ids = Vec::with_capacity(rows.len());
        for r in rows {
            ids.push(r.try_get("id")?);
        }
        Ok(ids)
    }

    pub async fn rpc_sync_routers(
        &self,
        router_ids: Option<&[String]>,
    ) -> Result<Vec<Value>, DbError> {
        let all_routers = self.list_routers().await?;
        let all_ports = self.list_ports().await?;
        let all_fips = self.list_floatingips().await?;
        let mut out = Vec::new();
        for r in all_routers {
            if let Some(filter_ids) = router_ids {
                if !filter_ids.iter().any(|id| id == &r.id) {
                    continue;
                }
            }
            let gw_port = r
                .gw_port_id
                .as_deref()
                .and_then(|gid| all_ports.iter().find(|p| p.id == gid))
                .and_then(|p| serde_json::to_value(p).ok());
            let interfaces: Vec<Value> = all_ports
                .iter()
                .filter(|p| {
                    p.device_id == r.id
                        && matches!(
                            p.device_owner.as_str(),
                            "network:router_interface"
                                | "network:router_interface_distributed"
                                | "network:ha_router_replicated_interface"
                        )
                })
                .filter_map(|p| serde_json::to_value(p).ok())
                .collect();
            let mut fips = Vec::new();
            for f in all_fips.iter().filter(|f| f.router_id.as_deref() == Some(&r.id)) {
                let mut f_val = serde_json::to_value(f).unwrap_or_else(|_| json!({}));
                let pfs = self.list_port_forwardings(&f.id).await.unwrap_or_default();
                if let Some(obj) = f_val.as_object_mut() {
                    obj.insert("port_forwardings".into(), Value::Array(pfs));
                }
                fips.push(f_val);
            }
            let mut r_val = serde_json::to_value(&r).unwrap_or_else(|_| json!({}));
            if let Some(obj) = r_val.as_object_mut() {
                obj.insert("gw_port".into(), gw_port.unwrap_or(Value::Null));
                obj.insert("_interfaces".into(), Value::Array(interfaces));
                obj.insert("_floatingips".into(), Value::Array(fips));
            }
            out.push(r_val);
        }
        Ok(out)
    }

    pub async fn rpc_update_floatingip_statuses(
        &self,
        router_id: &str,
        statuses: &[(String, String)],
    ) -> Result<usize, DbError> {
        let mut updated = 0usize;
        for (fip_id, status) in statuses {
            let res = sqlx::query::<MySql>("UPDATE floatingips SET status = ? WHERE id = ?")
                .bind(status)
                .bind(fip_id)
                .execute(&self.pool)
                .await?;
            if res.rows_affected() > 0 {
                updated += 1;
            }
        }
        // Per upstream L3RpcCallback.update_floatingip_statuses: any FIP last known
        // on this router that is now disassociated is marked DOWN.
        let _ = sqlx::query::<MySql>(
            "UPDATE floatingips SET status = 'DOWN'
             WHERE last_known_router_id = ? AND router_id IS NULL",
        )
        .bind(router_id)
        .execute(&self.pool)
        .await?;
        Ok(updated)
    }

    pub async fn rpc_get_external_network_id(&self) -> Result<Option<String>, DbError> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT network_id FROM externalnetworks LIMIT 1")
                .fetch_optional(&self.pool)
                .await?;
        Ok(row)
    }
}
