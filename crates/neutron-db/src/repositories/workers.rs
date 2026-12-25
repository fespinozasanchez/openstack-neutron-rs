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
        let router_row = sqlx::query("SELECT id, gw_port_id FROM routers WHERE id = ? LIMIT 1")
            .bind(router_id)
            .fetch_optional(&self.pool)
            .await?;
        let Some(rr) = router_row else {
            return Ok(None);
        };
        let gw_port_id: Option<String> = rr.try_get("gw_port_id")?;
        let Some(gw_id) = gw_port_id.filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let gw_port = self.rpc_get_device_details(&gw_id).await?;
        let Some(gw) = gw_port else {
            return Ok(None);
        };
        let ext_net_id = gw["network_id"].as_str().unwrap_or_default().to_string();
        let net_row = sqlx::query(
            "SELECT id, name, project_id, admin_state_up, status, mtu FROM networks WHERE id = ? LIMIT 1",
        )
        .bind(&ext_net_id)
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
        Ok(Some(json!({
            "gw_port": gw,
            "transit_port": Value::Null,
            "external_network": external_network,
        })))
    }
}
