use crate::{
    error::{DbError, map_conflict},
    models::{QosPolicyRecord, SubPortRecord, TrunkRecord},
    store::NeutronStore,
};
use serde_json::{Value, json};
use sqlx::{MySql, Row};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

impl NeutronStore {
    // --- QoS Policies & All 5 Rule Types ---

    pub async fn list_qos_policies(&self) -> Result<Vec<QosPolicyRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT qp.id, qp.name, qp.project_id, qp.standard_attr_id,
                    sa.revision_number, sa.description, sa.created_at, sa.updated_at,
                    qpd.qos_policy_id AS is_def
             FROM qos_policies qp
             JOIN standardattributes sa ON sa.id = qp.standard_attr_id
             LEFT JOIN qos_policies_default qpd ON qpd.qos_policy_id = qp.id
             ORDER BY sa.created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;

        let shared_rows = sqlx::query(
            "SELECT DISTINCT object_id FROM qospolicyrbacs WHERE action = 'access_as_shared' AND target_project = '*'",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut shared_set: HashSet<String> = HashSet::new();
        for r in shared_rows {
            if let Ok(id) = r.try_get::<String, _>("object_id") {
                shared_set.insert(id);
            }
        }

        let mut rules_by_pol: HashMap<String, Vec<Value>> = HashMap::new();
        for r in sqlx::query("SELECT id, qos_policy_id, max_kbps, max_burst_kbps, direction FROM qos_bandwidth_limit_rules")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default()
        {
            let pid: String = r.try_get("qos_policy_id")?;
            rules_by_pol.entry(pid).or_default().push(json!({
                "id": r.try_get::<String, _>("id")?,
                "type": "bandwidth_limit",
                "max_kbps": r.try_get::<Option<i32>, _>("max_kbps")?,
                "max_burst_kbps": r.try_get::<Option<i32>, _>("max_burst_kbps")?,
                "direction": r.try_get::<String, _>("direction")?
            }));
        }
        for r in sqlx::query("SELECT id, qos_policy_id, dscp_mark FROM qos_dscp_marking_rules")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default()
        {
            let pid: String = r.try_get("qos_policy_id")?;
            rules_by_pol.entry(pid).or_default().push(json!({
                "id": r.try_get::<String, _>("id")?,
                "type": "dscp_marking",
                "dscp_mark": r.try_get::<Option<i32>, _>("dscp_mark")?
            }));
        }
        for r in sqlx::query("SELECT id, qos_policy_id, min_kbps, direction FROM qos_minimum_bandwidth_rules")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default()
        {
            let pid: String = r.try_get("qos_policy_id")?;
            rules_by_pol.entry(pid).or_default().push(json!({
                "id": r.try_get::<String, _>("id")?,
                "type": "minimum_bandwidth",
                "min_kbps": r.try_get::<Option<i32>, _>("min_kbps")?,
                "direction": r.try_get::<String, _>("direction")?
            }));
        }
        for r in sqlx::query("SELECT id, qos_policy_id, min_kpps, direction FROM qos_minimum_packet_rate_rules")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default()
        {
            let pid: String = r.try_get("qos_policy_id")?;
            rules_by_pol.entry(pid).or_default().push(json!({
                "id": r.try_get::<String, _>("id")?,
                "type": "minimum_packet_rate",
                "min_kpps": r.try_get::<Option<i32>, _>("min_kpps")?,
                "direction": r.try_get::<String, _>("direction")?
            }));
        }
        for r in sqlx::query("SELECT id, qos_policy_id, max_kpps, max_burst_kpps, direction FROM qos_packet_rate_limit_rules")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default()
        {
            let pid: String = r.try_get("qos_policy_id")?;
            rules_by_pol.entry(pid).or_default().push(json!({
                "id": r.try_get::<String, _>("id")?,
                "type": "packet_rate_limit",
                "max_kpps": r.try_get::<Option<i32>, _>("max_kpps")?,
                "max_burst_kpps": r.try_get::<Option<i32>, _>("max_burst_kpps")?,
                "direction": r.try_get::<String, _>("direction")?
            }));
        }

        let tags_map = self.load_tags_map().await.unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            let std_id: i64 = r.try_get("standard_attr_id")?;
            out.push(QosPolicyRecord {
                id: id.clone(),
                project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                name: r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                shared: shared_set.contains(&id),
                is_default: r.try_get::<Option<String>, _>("is_def")?.is_some(),
                rules: rules_by_pol.remove(&id).unwrap_or_default(),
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

    pub async fn create_qos_policy(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        shared: bool,
    ) -> Result<QosPolicyRecord, DbError> {
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("qos_policies", description).await?;
        sqlx::query::<MySql>(
            "INSERT INTO qos_policies (id, name, project_id, standard_attr_id) VALUES (?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(name)
        .bind(project_id)
        .bind(std_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        if shared {
            let _ = sqlx::query::<MySql>(
                "INSERT INTO qospolicyrbacs (id, object_id, project_id, target_project, action)
                 VALUES (?, ?, ?, '*', 'access_as_shared')",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(&id)
            .bind(project_id)
            .execute(&self.pool)
            .await;
        }
        self.list_qos_policies()
            .await?
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| DbError::NotFound(format!("QosPolicy {id}")))
    }

    pub async fn get_qos_policy(&self, id: &str) -> Result<QosPolicyRecord, DbError> {
        self.list_qos_policies()
            .await?
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| DbError::NotFound(format!("QosPolicy {id}")))
    }

    pub async fn update_qos_policy(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        shared: Option<bool>,
        is_default: Option<bool>,
    ) -> Result<QosPolicyRecord, DbError> {
        let cur = self.get_qos_policy(id).await?;
        sqlx::query::<MySql>("UPDATE qos_policies SET name = ? WHERE id = ?")
            .bind(name.unwrap_or(&cur.name))
            .bind(id)
            .execute(&self.pool)
            .await?;
        if let Some(sh) = shared {
            if sh && !cur.shared {
                let _ = sqlx::query::<MySql>(
                    "INSERT IGNORE INTO qospolicyrbacs (id, object_id, project_id, target_project, action)
                     VALUES (?, ?, ?, '*', 'access_as_shared')",
                )
                .bind(Uuid::new_v4().to_string())
                .bind(id)
                .bind(&cur.project_id)
                .execute(&self.pool)
                .await;
            } else if !sh && cur.shared {
                let _ = sqlx::query::<MySql>(
                    "DELETE FROM qospolicyrbacs WHERE object_id = ? AND action = 'access_as_shared' AND target_project = '*'",
                )
                .bind(id)
                .execute(&self.pool)
                .await;
            }
        }
        if let Some(def) = is_default {
            if def && !cur.is_default {
                let _ = sqlx::query::<MySql>(
                    "INSERT IGNORE INTO qos_policies_default (qos_policy_id, project_id) VALUES (?, ?)",
                )
                .bind(id)
                .bind(&cur.project_id)
                .execute(&self.pool)
                .await;
            } else if !def && cur.is_default {
                let _ = sqlx::query::<MySql>(
                    "DELETE FROM qos_policies_default WHERE qos_policy_id = ?",
                )
                .bind(id)
                .execute(&self.pool)
                .await;
            }
        }
        self.bump_standard_attr(cur.standard_attr_id, description).await?;
        self.get_qos_policy(id).await
    }

    pub async fn delete_qos_policy(&self, id: &str) -> Result<(), DbError> {
        let cur = self
            .list_qos_policies()
            .await?
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| DbError::NotFound(format!("QosPolicy {id}")))?;
        for (tbl, resource) in [
            ("qos_network_policy_bindings", "network"),
            ("qos_port_policy_bindings", "port"),
            ("qos_fip_policy_bindings", "floatingip"),
            ("qos_router_gw_policy_bindings", "router"),
        ] {
            let cnt: i64 =
                sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {tbl} WHERE policy_id = ?"))
                    .bind(id)
                    .fetch_one(&self.pool)
                    .await?;
            if cnt > 0 {
                return Err(DbError::Conflict(format!(
                    "QoS policy {id} is used by one or more {resource}s"
                )));
            }
        }
        sqlx::query::<MySql>("DELETE FROM qos_policies_default WHERE qos_policy_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        for tbl in [
            "qos_bandwidth_limit_rules",
            "qos_dscp_marking_rules",
            "qos_minimum_bandwidth_rules",
            "qos_minimum_packet_rate_rules",
            "qos_packet_rate_limit_rules",
        ] {
            sqlx::query::<MySql>(&format!("DELETE FROM {tbl} WHERE qos_policy_id = ?"))
                .bind(id)
                .execute(&self.pool)
                .await?;
        }
        sqlx::query::<MySql>("DELETE FROM qospolicyrbacs WHERE object_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM qos_policies WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        self.delete_standard_attr(cur.standard_attr_id).await?;
        Ok(())
    }

    pub async fn create_qos_bandwidth_rule(
        &self,
        policy_id: &str,
        max_kbps: i32,
        max_burst_kbps: i32,
        direction: &str,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO qos_bandwidth_limit_rules (id, qos_policy_id, max_kbps, max_burst_kbps, direction)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(policy_id)
        .bind(max_kbps)
        .bind(max_burst_kbps)
        .bind(direction)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(json!({
            "id": id,
            "max_kbps": max_kbps,
            "max_burst_kbps": max_burst_kbps,
            "direction": direction
        }))
    }

    pub async fn create_qos_dscp_rule(&self, policy_id: &str, dscp_mark: i32) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO qos_dscp_marking_rules (id, qos_policy_id, dscp_mark) VALUES (?, ?, ?)",
        )
        .bind(&id)
        .bind(policy_id)
        .bind(dscp_mark)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(json!({ "id": id, "dscp_mark": dscp_mark }))
    }

    pub async fn list_qos_bandwidth_rules(&self, policy_id: &str) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, max_kbps, max_burst_kbps, direction FROM qos_bandwidth_limit_rules WHERE qos_policy_id = ?",
        )
        .bind(policy_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "max_kbps": r.try_get::<Option<i32>, _>("max_kbps")?,
                "max_burst_kbps": r.try_get::<Option<i32>, _>("max_burst_kbps")?,
                "direction": r.try_get::<String, _>("direction")?
            }));
        }
        Ok(out)
    }

    pub async fn get_qos_bandwidth_rule(&self, policy_id: &str, rule_id: &str) -> Result<Value, DbError> {
        self.list_qos_bandwidth_rules(policy_id)
            .await?
            .into_iter()
            .find(|r| r["id"].as_str() == Some(rule_id))
            .ok_or_else(|| DbError::NotFound(format!("BandwidthLimitRule {rule_id}")))
    }

    pub async fn update_qos_bandwidth_rule(
        &self,
        policy_id: &str,
        rule_id: &str,
        max_kbps: Option<i32>,
        max_burst_kbps: Option<i32>,
        direction: Option<&str>,
    ) -> Result<Value, DbError> {
        let cur = self.get_qos_bandwidth_rule(policy_id, rule_id).await?;
        let mk = max_kbps.unwrap_or(cur["max_kbps"].as_i64().unwrap_or(0) as i32);
        let mb = max_burst_kbps.unwrap_or(cur["max_burst_kbps"].as_i64().unwrap_or(0) as i32);
        let dir = direction.unwrap_or(cur["direction"].as_str().unwrap_or("egress"));
        sqlx::query::<MySql>(
            "UPDATE qos_bandwidth_limit_rules SET max_kbps = ?, max_burst_kbps = ?, direction = ? WHERE qos_policy_id = ? AND id = ?",
        )
        .bind(mk)
        .bind(mb)
        .bind(dir)
        .bind(policy_id)
        .bind(rule_id)
        .execute(&self.pool)
        .await?;
        self.get_qos_bandwidth_rule(policy_id, rule_id).await
    }

    pub async fn list_qos_dscp_rules(&self, policy_id: &str) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, dscp_mark FROM qos_dscp_marking_rules WHERE qos_policy_id = ?",
        )
        .bind(policy_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "dscp_mark": r.try_get::<Option<i32>, _>("dscp_mark")?
            }));
        }
        Ok(out)
    }

    pub async fn get_qos_dscp_rule(&self, policy_id: &str, rule_id: &str) -> Result<Value, DbError> {
        self.list_qos_dscp_rules(policy_id)
            .await?
            .into_iter()
            .find(|r| r["id"].as_str() == Some(rule_id))
            .ok_or_else(|| DbError::NotFound(format!("DscpMarkingRule {rule_id}")))
    }

    pub async fn update_qos_dscp_rule(
        &self,
        policy_id: &str,
        rule_id: &str,
        dscp_mark: Option<i32>,
    ) -> Result<Value, DbError> {
        let cur = self.get_qos_dscp_rule(policy_id, rule_id).await?;
        let dm = dscp_mark.unwrap_or(cur["dscp_mark"].as_i64().unwrap_or(0) as i32);
        sqlx::query::<MySql>(
            "UPDATE qos_dscp_marking_rules SET dscp_mark = ? WHERE qos_policy_id = ? AND id = ?",
        )
        .bind(dm)
        .bind(policy_id)
        .bind(rule_id)
        .execute(&self.pool)
        .await?;
        self.get_qos_dscp_rule(policy_id, rule_id).await
    }

    // --- QoS Minimum Bandwidth Rules ---

    pub async fn list_qos_minimum_bandwidth_rules(&self, policy_id: &str) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, min_kbps, direction FROM qos_minimum_bandwidth_rules WHERE qos_policy_id = ?",
        )
        .bind(policy_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "min_kbps": r.try_get::<Option<i32>, _>("min_kbps")?,
                "direction": r.try_get::<String, _>("direction")?
            }));
        }
        Ok(out)
    }

    pub async fn get_qos_minimum_bandwidth_rule(
        &self,
        policy_id: &str,
        rule_id: &str,
    ) -> Result<Value, DbError> {
        self.list_qos_minimum_bandwidth_rules(policy_id)
            .await?
            .into_iter()
            .find(|r| r["id"].as_str() == Some(rule_id))
            .ok_or_else(|| DbError::NotFound(format!("MinimumBandwidthRule {rule_id}")))
    }

    pub async fn create_qos_minimum_bandwidth_rule(
        &self,
        policy_id: &str,
        min_kbps: i32,
        direction: &str,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO qos_minimum_bandwidth_rules (id, qos_policy_id, min_kbps, direction)
             VALUES (?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(policy_id)
        .bind(min_kbps)
        .bind(direction)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(json!({
            "id": id,
            "min_kbps": min_kbps,
            "direction": direction
        }))
    }

    pub async fn update_qos_minimum_bandwidth_rule(
        &self,
        policy_id: &str,
        rule_id: &str,
        min_kbps: Option<i32>,
        direction: Option<&str>,
    ) -> Result<Value, DbError> {
        let cur = self.get_qos_minimum_bandwidth_rule(policy_id, rule_id).await?;
        let mk = min_kbps.unwrap_or(cur["min_kbps"].as_i64().unwrap_or(0) as i32);
        let dir = direction.unwrap_or(cur["direction"].as_str().unwrap_or("egress"));
        sqlx::query::<MySql>(
            "UPDATE qos_minimum_bandwidth_rules SET min_kbps = ?, direction = ? WHERE qos_policy_id = ? AND id = ?",
        )
        .bind(mk)
        .bind(dir)
        .bind(policy_id)
        .bind(rule_id)
        .execute(&self.pool)
        .await?;
        self.get_qos_minimum_bandwidth_rule(policy_id, rule_id).await
    }

    // --- QoS Minimum Packet Rate Rules ---

    pub async fn list_qos_minimum_packet_rate_rules(&self, policy_id: &str) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, min_kpps, direction FROM qos_minimum_packet_rate_rules WHERE qos_policy_id = ?",
        )
        .bind(policy_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "min_kpps": r.try_get::<Option<i32>, _>("min_kpps")?,
                "direction": r.try_get::<String, _>("direction")?
            }));
        }
        Ok(out)
    }

    pub async fn get_qos_minimum_packet_rate_rule(
        &self,
        policy_id: &str,
        rule_id: &str,
    ) -> Result<Value, DbError> {
        self.list_qos_minimum_packet_rate_rules(policy_id)
            .await?
            .into_iter()
            .find(|r| r["id"].as_str() == Some(rule_id))
            .ok_or_else(|| DbError::NotFound(format!("MinimumPacketRateRule {rule_id}")))
    }

    pub async fn create_qos_minimum_packet_rate_rule(
        &self,
        policy_id: &str,
        min_kpps: i32,
        direction: &str,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO qos_minimum_packet_rate_rules (id, qos_policy_id, min_kpps, direction)
             VALUES (?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(policy_id)
        .bind(min_kpps)
        .bind(direction)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(json!({
            "id": id,
            "min_kpps": min_kpps,
            "direction": direction
        }))
    }

    pub async fn update_qos_minimum_packet_rate_rule(
        &self,
        policy_id: &str,
        rule_id: &str,
        min_kpps: Option<i32>,
        direction: Option<&str>,
    ) -> Result<Value, DbError> {
        let cur = self.get_qos_minimum_packet_rate_rule(policy_id, rule_id).await?;
        let mk = min_kpps.unwrap_or(cur["min_kpps"].as_i64().unwrap_or(0) as i32);
        let dir = direction.unwrap_or(cur["direction"].as_str().unwrap_or("egress"));
        sqlx::query::<MySql>(
            "UPDATE qos_minimum_packet_rate_rules SET min_kpps = ?, direction = ? WHERE qos_policy_id = ? AND id = ?",
        )
        .bind(mk)
        .bind(dir)
        .bind(policy_id)
        .bind(rule_id)
        .execute(&self.pool)
        .await?;
        self.get_qos_minimum_packet_rate_rule(policy_id, rule_id).await
    }

    // --- QoS Packet Rate Limit Rules ---

    pub async fn list_qos_packet_rate_limit_rules(&self, policy_id: &str) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, max_kpps, max_burst_kpps, direction FROM qos_packet_rate_limit_rules WHERE qos_policy_id = ?",
        )
        .bind(policy_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "max_kpps": r.try_get::<Option<i32>, _>("max_kpps")?,
                "max_burst_kpps": r.try_get::<Option<i32>, _>("max_burst_kpps")?,
                "direction": r.try_get::<String, _>("direction")?
            }));
        }
        Ok(out)
    }

    pub async fn get_qos_packet_rate_limit_rule(
        &self,
        policy_id: &str,
        rule_id: &str,
    ) -> Result<Value, DbError> {
        self.list_qos_packet_rate_limit_rules(policy_id)
            .await?
            .into_iter()
            .find(|r| r["id"].as_str() == Some(rule_id))
            .ok_or_else(|| DbError::NotFound(format!("PacketRateLimitRule {rule_id}")))
    }

    pub async fn create_qos_packet_rate_limit_rule(
        &self,
        policy_id: &str,
        max_kpps: i32,
        max_burst_kpps: i32,
        direction: &str,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO qos_packet_rate_limit_rules (id, qos_policy_id, max_kpps, max_burst_kpps, direction)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(policy_id)
        .bind(max_kpps)
        .bind(max_burst_kpps)
        .bind(direction)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(json!({
            "id": id,
            "max_kpps": max_kpps,
            "max_burst_kpps": max_burst_kpps,
            "direction": direction
        }))
    }

    pub async fn update_qos_packet_rate_limit_rule(
        &self,
        policy_id: &str,
        rule_id: &str,
        max_kpps: Option<i32>,
        max_burst_kpps: Option<i32>,
        direction: Option<&str>,
    ) -> Result<Value, DbError> {
        let cur = self.get_qos_packet_rate_limit_rule(policy_id, rule_id).await?;
        let mk = max_kpps.unwrap_or(cur["max_kpps"].as_i64().unwrap_or(0) as i32);
        let mb = max_burst_kpps.unwrap_or(cur["max_burst_kpps"].as_i64().unwrap_or(0) as i32);
        let dir = direction.unwrap_or(cur["direction"].as_str().unwrap_or("egress"));
        sqlx::query::<MySql>(
            "UPDATE qos_packet_rate_limit_rules SET max_kpps = ?, max_burst_kpps = ?, direction = ? WHERE qos_policy_id = ? AND id = ?",
        )
        .bind(mk)
        .bind(mb)
        .bind(dir)
        .bind(policy_id)
        .bind(rule_id)
        .execute(&self.pool)
        .await?;
        self.get_qos_packet_rate_limit_rule(policy_id, rule_id).await
    }

    /// Resolve parent `qos_policy_id` for a rule by ID (used by `qos-rules-alias` endpoints).
    pub async fn find_qos_rule_policy_id(&self, table: &str, rule_id: &str) -> Result<String, DbError> {
        let tbl = match table {
            "bandwidth_limit_rules" => "qos_bandwidth_limit_rules",
            "dscp_marking_rules" => "qos_dscp_marking_rules",
            "minimum_bandwidth_rules" => "qos_minimum_bandwidth_rules",
            "minimum_packet_rate_rules" => "qos_minimum_packet_rate_rules",
            "packet_rate_limit_rules" => "qos_packet_rate_limit_rules",
            _ => return Err(DbError::BadRequest(format!("Unknown QoS rule table {table}"))),
        };
        let sql = format!("SELECT qos_policy_id FROM {tbl} WHERE id = ?");
        let row: Option<String> = sqlx::query_scalar(&sql)
            .bind(rule_id)
            .fetch_optional(&self.pool)
            .await?;
        row.ok_or_else(|| DbError::NotFound(format!("QoS rule {rule_id}")))
    }

    pub async fn delete_qos_rule(&self, table: &str, policy_id: &str, rule_id: &str) -> Result<(), DbError> {
        let tbl = match table {
            "bandwidth_limit_rules" => "qos_bandwidth_limit_rules",
            "dscp_marking_rules" => "qos_dscp_marking_rules",
            "minimum_bandwidth_rules" => "qos_minimum_bandwidth_rules",
            "minimum_packet_rate_rules" => "qos_minimum_packet_rate_rules",
            "packet_rate_limit_rules" => "qos_packet_rate_limit_rules",
            _ => return Err(DbError::BadRequest(format!("Unknown QoS rule table {table}"))),
        };
        let res = sqlx::query::<MySql>(&format!(
            "DELETE FROM {tbl} WHERE qos_policy_id = ? AND id = ?"
        ))
        .bind(policy_id)
        .bind(rule_id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("QoS rule {rule_id}")));
        }
        Ok(())
    }

    // --- Trunks & Subports ---

    pub async fn list_trunks(&self) -> Result<Vec<TrunkRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT t.id, t.project_id, t.name, t.port_id, t.status, t.admin_state_up, t.standard_attr_id,
                    sa.revision_number, sa.description, sa.created_at, sa.updated_at
             FROM trunks t
             JOIN standardattributes sa ON sa.id = t.standard_attr_id
             ORDER BY sa.created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        let sp_rows = sqlx::query("SELECT trunk_id, port_id, segmentation_type, segmentation_id FROM subports")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut sp_by_trunk: HashMap<String, Vec<SubPortRecord>> = HashMap::new();
        for r in sp_rows {
            let tid: String = r.try_get("trunk_id")?;
            sp_by_trunk.entry(tid).or_default().push(SubPortRecord {
                port_id: r.try_get("port_id")?,
                segmentation_type: r.try_get("segmentation_type")?,
                segmentation_id: r.try_get("segmentation_id")?,
            });
        }
        let tags_map = self.load_tags_map().await.unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            let std_id: i64 = r.try_get("standard_attr_id")?;
            out.push(TrunkRecord {
                id: id.clone(),
                project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                name: r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                port_id: r.try_get("port_id")?,
                status: r.try_get::<Option<String>, _>("status")?.unwrap_or_else(|| "ACTIVE".into()),
                admin_state_up: r.try_get::<Option<i8>, _>("admin_state_up")?.unwrap_or(1) != 0,
                sub_ports: sp_by_trunk.remove(&id).unwrap_or_default(),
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

    pub async fn create_trunk(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        port_id: &str,
        admin_state_up: bool,
        sub_ports: &[SubPortRecord],
    ) -> Result<TrunkRecord, DbError> {
        let parent_port = self.get_port(port_id).await?;
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("trunks", description).await?;
        sqlx::query::<MySql>(
            "INSERT INTO trunks (admin_state_up, project_id, id, name, port_id, status, standard_attr_id)
             VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)",
        )
        .bind(if admin_state_up { 1i8 } else { 0i8 })
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(port_id)
        .bind(std_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;

        for sp in sub_ports {
            sqlx::query::<MySql>(
                "INSERT INTO subports (port_id, trunk_id, segmentation_type, segmentation_id) VALUES (?, ?, ?, ?)",
            )
            .bind(&sp.port_id)
            .bind(&id)
            .bind(&sp.segmentation_type)
            .bind(sp.segmentation_id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
            // 1:1 with `neutron/services/trunk/drivers/ovn/trunk_driver.py:88-92`:
            // mark subport `device_owner='trunk:subport'` and mirror parent port status.
            sqlx::query::<MySql>(
                "UPDATE ports SET device_owner = 'trunk:subport', status = ? WHERE id = ?",
            )
            .bind(&parent_port.status)
            .bind(&sp.port_id)
            .execute(&self.pool)
            .await?;
        }
        self.list_trunks()
            .await?
            .into_iter()
            .find(|t| t.id == id)
            .ok_or_else(|| DbError::NotFound(format!("Trunk {id}")))
    }

    pub async fn mutate_trunk_subports(
        &self,
        trunk_id: &str,
        sub_ports: &[SubPortRecord],
        add: bool,
    ) -> Result<TrunkRecord, DbError> {
        let cur = self
            .list_trunks()
            .await?
            .into_iter()
            .find(|t| t.id == trunk_id)
            .ok_or_else(|| DbError::NotFound(format!("Trunk {trunk_id}")))?;
        let parent_status = self
            .get_port(&cur.port_id)
            .await
            .map(|p| p.status)
            .unwrap_or_else(|_| "DOWN".into());
        for sp in sub_ports {
            if add {
                sqlx::query::<MySql>(
                    "INSERT INTO subports (port_id, trunk_id, segmentation_type, segmentation_id) VALUES (?, ?, ?, ?)",
                )
                .bind(&sp.port_id)
                .bind(trunk_id)
                .bind(&sp.segmentation_type)
                .bind(sp.segmentation_id)
                .execute(&self.pool)
                .await
                .map_err(map_conflict)?;
                sqlx::query::<MySql>(
                    "UPDATE ports SET device_owner = 'trunk:subport', status = ? WHERE id = ?",
                )
                .bind(&parent_status)
                .bind(&sp.port_id)
                .execute(&self.pool)
                .await?;
            } else {
                sqlx::query::<MySql>("DELETE FROM subports WHERE trunk_id = ? AND port_id = ?")
                    .bind(trunk_id)
                    .bind(&sp.port_id)
                    .execute(&self.pool)
                    .await?;
                sqlx::query::<MySql>(
                    "UPDATE ports SET device_owner = '', status = 'DOWN' WHERE id = ? AND device_owner = 'trunk:subport'",
                )
                .bind(&sp.port_id)
                .execute(&self.pool)
                .await?;
            }
        }
        self.bump_standard_attr(cur.standard_attr_id, None).await?;
        self.list_trunks()
            .await?
            .into_iter()
            .find(|t| t.id == trunk_id)
            .ok_or_else(|| DbError::NotFound(format!("Trunk {trunk_id}")))
    }

    pub async fn get_trunk(&self, id: &str) -> Result<TrunkRecord, DbError> {
        self.list_trunks()
            .await?
            .into_iter()
            .find(|t| t.id == id)
            .ok_or_else(|| DbError::NotFound(format!("Trunk {id}")))
    }

    /// Returns all port IDs whose effective QoS policy is `policy_id`
    /// (direct port bindings + ports on networks bound to `policy_id` without a port override).
    pub async fn list_port_ids_using_qos_policy(
        &self,
        policy_id: &str,
    ) -> Result<Vec<String>, DbError> {
        let rows = sqlx::query(
            "SELECT port_id FROM qos_port_policy_bindings WHERE policy_id = ?
             UNION
             SELECT p.id AS port_id
             FROM ports p
             JOIN qos_network_policy_bindings qnp ON qnp.network_id = p.network_id
             LEFT JOIN qos_port_policy_bindings qpp ON qpp.port_id = p.id
             WHERE qnp.policy_id = ? AND qpp.policy_id IS NULL",
        )
        .bind(policy_id)
        .bind(policy_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(r.try_get("port_id")?);
        }
        Ok(out)
    }

    /// Returns `(subport_id, parent_port_id, segmentation_id)` for all trunk subports.
    pub async fn list_all_subports_with_parent(
        &self,
    ) -> Result<Vec<(String, String, i32)>, DbError> {
        let rows = sqlx::query(
            "SELECT sp.port_id, t.port_id AS parent_port_id, sp.segmentation_id
             FROM subports sp
             JOIN trunks t ON t.id = sp.trunk_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((
                r.try_get("port_id")?,
                r.try_get("parent_port_id")?,
                r.try_get("segmentation_id")?,
            ));
        }
        Ok(out)
    }

    /// Returns `(port_id, network_id, effective_qos_policy_id)` for all ports that
    /// have either a port-level or network-level QoS policy bound.
    pub async fn list_ports_with_effective_qos(
        &self,
    ) -> Result<Vec<(String, String, String)>, DbError> {
        let rows = sqlx::query(
            "SELECT p.id AS port_id, p.network_id,
                    COALESCE(qpp.policy_id, qnp.policy_id) AS policy_id
             FROM ports p
             LEFT JOIN qos_port_policy_bindings qpp ON qpp.port_id = p.id
             LEFT JOIN qos_network_policy_bindings qnp ON qnp.network_id = p.network_id
             WHERE qpp.policy_id IS NOT NULL OR qnp.policy_id IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((
                r.try_get("port_id")?,
                r.try_get("network_id")?,
                r.try_get("policy_id")?,
            ));
        }
        Ok(out)
    }

    /// Returns `(parent_port_id, vlan_tag)` when `port_id` is registered as a trunk subport.
    pub async fn get_subport_parent(&self, port_id: &str) -> Result<Option<(String, i32)>, DbError> {
        let row = sqlx::query(
            "SELECT t.port_id AS parent_port_id, sp.segmentation_id
             FROM subports sp
             JOIN trunks t ON t.id = sp.trunk_id
             WHERE sp.port_id = ?
             LIMIT 1",
        )
        .bind(port_id)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(r) => {
                let parent_port_id: String = r.try_get("parent_port_id")?;
                let vlan_tag: i32 = r.try_get("segmentation_id")?;
                Ok(Some((parent_port_id, vlan_tag)))
            }
            None => Ok(None),
        }
    }

    pub async fn update_trunk(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        admin_state_up: Option<bool>,
    ) -> Result<TrunkRecord, DbError> {
        let cur = self.get_trunk(id).await?;
        sqlx::query::<MySql>("UPDATE trunks SET name = ?, admin_state_up = ? WHERE id = ?")
            .bind(name.unwrap_or(&cur.name))
            .bind(if admin_state_up.unwrap_or(cur.admin_state_up) { 1i8 } else { 0i8 })
            .bind(id)
            .execute(&self.pool)
            .await?;
        self.bump_standard_attr(cur.standard_attr_id, description).await?;
        self.get_trunk(id).await
    }

    pub async fn delete_trunk(&self, id: &str) -> Result<(), DbError> {
        let cur = self
            .list_trunks()
            .await?
            .into_iter()
            .find(|t| t.id == id)
            .ok_or_else(|| DbError::NotFound(format!("Trunk {id}")))?;
        for sp in &cur.sub_ports {
            let _ = sqlx::query::<MySql>(
                "UPDATE ports SET device_owner = '', status = 'DOWN' WHERE id = ? AND device_owner = 'trunk:subport'",
            )
            .bind(&sp.port_id)
            .execute(&self.pool)
            .await;
        }
        let _ = sqlx::query::<MySql>("DELETE FROM subports WHERE trunk_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await;
        sqlx::query::<MySql>("DELETE FROM trunks WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        self.delete_standard_attr(cur.standard_attr_id).await?;
        Ok(())
    }
}
