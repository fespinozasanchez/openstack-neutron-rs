use crate::{
    error::{DbError, map_conflict},
    models::{AgentRecord, RbacPolicyRecord},
    store::NeutronStore,
};
use chrono::Utc;
use serde_json::{Value, json};
use sqlx::{MySql, Row};
use std::collections::HashMap;
use uuid::Uuid;

const RBAC_TABLES: [(&str, &str); 6] = [
    ("network", "networkrbacs"),
    ("security_group", "securitygrouprbacs"),
    ("qos_policy", "qospolicyrbacs"),
    ("address_scope", "addressscoperbacs"),
    ("subnetpool", "subnetpoolrbacs"),
    ("address_group", "addressgrouprbacs"),
];

impl NeutronStore {
    // --- RBAC Policies (all 6 Neutron RBAC tables) ---

    pub async fn list_rbac_policies(&self) -> Result<Vec<RbacPolicyRecord>, DbError> {
        let mut out = Vec::new();
        for (obj_type, tbl) in RBAC_TABLES {
            let sql = format!(
                "SELECT id, object_id, project_id, target_project, action FROM {tbl}"
            );
            if let Ok(rows) = sqlx::query(&sql).fetch_all(&self.pool).await {
                for r in rows {
                    out.push(RbacPolicyRecord {
                        id: r.try_get("id")?,
                        object_id: r.try_get("object_id")?,
                        project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                        target_tenant: r.try_get("target_project")?,
                        action: r.try_get("action")?,
                        object_type: obj_type.to_string(),
                    });
                }
            }
        }
        Ok(out)
    }

    pub async fn create_rbac_policy(
        &self,
        project_id: &str,
        object_type: &str,
        object_id: &str,
        action: &str,
        target_tenant: &str,
    ) -> Result<RbacPolicyRecord, DbError> {
        let tbl = RBAC_TABLES
            .iter()
            .find(|(t, _)| *t == object_type)
            .map(|(_, tbl)| *tbl)
            .ok_or_else(|| DbError::BadRequest(format!("Unsupported RBAC object_type: {object_type}")))?;
        let id = Uuid::new_v4().to_string();
        let sql = format!(
            "INSERT INTO {tbl} (id, object_id, project_id, target_project, action) VALUES (?, ?, ?, ?, ?)"
        );
        sqlx::query::<MySql>(&sql)
            .bind(&id)
            .bind(object_id)
            .bind(project_id)
            .bind(target_tenant)
            .bind(action)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        Ok(RbacPolicyRecord {
            id,
            project_id: project_id.to_string(),
            object_type: object_type.to_string(),
            object_id: object_id.to_string(),
            action: action.to_string(),
            target_tenant: target_tenant.to_string(),
        })
    }

    pub async fn get_rbac_policy(&self, id: &str) -> Result<RbacPolicyRecord, DbError> {
        self.list_rbac_policies()
            .await?
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| DbError::NotFound(format!("RBAC policy {id}")))
    }

    pub async fn update_rbac_policy(
        &self,
        id: &str,
        target_tenant: &str,
    ) -> Result<RbacPolicyRecord, DbError> {
        let cur = self.get_rbac_policy(id).await?;
        let tbl = RBAC_TABLES
            .iter()
            .find(|(t, _)| *t == cur.object_type)
            .map(|(_, tbl)| *tbl)
            .ok_or_else(|| DbError::NotFound(format!("RBAC policy {id}")))?;
        let sql = format!("UPDATE {tbl} SET target_project = ? WHERE id = ?");
        sqlx::query::<MySql>(&sql)
            .bind(target_tenant)
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        self.get_rbac_policy(id).await
    }

    pub async fn delete_rbac_policy(&self, id: &str) -> Result<(), DbError> {
        for (_, tbl) in RBAC_TABLES {
            let sql = format!("DELETE FROM {tbl} WHERE id = ?");
            if let Ok(res) = sqlx::query::<MySql>(&sql).bind(id).execute(&self.pool).await {
                if res.rows_affected() > 0 {
                    return Ok(());
                }
            }
        }
        Err(DbError::NotFound(format!("RBAC policy {id}")))
    }

    // --- Quotas & Quota Usage ---

    pub async fn get_project_quotas(&self, project_id: &str) -> Result<HashMap<String, i32>, DbError> {
        let rows = sqlx::query("SELECT resource, `limit` FROM quotas WHERE project_id = ?")
            .bind(project_id)
            .fetch_all(&self.pool)
            .await?;
        let mut map = HashMap::new();
        for r in rows {
            map.insert(r.try_get("resource")?, r.try_get("limit")?);
        }
        Ok(map)
    }

    pub async fn list_all_quotas(&self) -> Result<HashMap<String, HashMap<String, i32>>, DbError> {
        let rows = sqlx::query("SELECT project_id, resource, `limit` FROM quotas")
            .fetch_all(&self.pool)
            .await?;
        let mut out: HashMap<String, HashMap<String, i32>> = HashMap::new();
        for r in rows {
            let pid: String = r.try_get("project_id")?;
            out.entry(pid)
                .or_default()
                .insert(r.try_get("resource")?, r.try_get("limit")?);
        }
        Ok(out)
    }

    pub async fn update_project_quotas(
        &self,
        project_id: &str,
        updates: &HashMap<String, i32>,
    ) -> Result<HashMap<String, i32>, DbError> {
        for (res_name, limit_val) in updates {
            let exists: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM quotas WHERE project_id = ? AND resource = ?",
            )
            .bind(project_id)
            .bind(res_name)
            .fetch_one(&self.pool)
            .await?;
            if exists > 0 {
                sqlx::query::<MySql>(
                    "UPDATE quotas SET `limit` = ? WHERE project_id = ? AND resource = ?",
                )
                .bind(limit_val)
                .bind(project_id)
                .bind(res_name)
                .execute(&self.pool)
                .await?;
            } else {
                sqlx::query::<MySql>(
                    "INSERT INTO quotas (id, project_id, resource, `limit`) VALUES (?, ?, ?, ?)",
                )
                .bind(Uuid::new_v4().to_string())
                .bind(project_id)
                .bind(res_name)
                .bind(limit_val)
                .execute(&self.pool)
                .await?;
            }
        }
        self.get_project_quotas(project_id).await
    }

    pub async fn delete_project_quotas(&self, project_id: &str) -> Result<(), DbError> {
        sqlx::query::<MySql>("DELETE FROM quotas WHERE project_id = ?")
            .bind(project_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn get_project_usage(&self, project_id: &str) -> Result<HashMap<String, i64>, DbError> {
        let mut map = HashMap::new();
        for (key, tbl) in [
            ("network", "networks"),
            ("subnet", "subnets"),
            ("subnetpool", "subnetpools"),
            ("port", "ports"),
            ("router", "routers"),
            ("floatingip", "floatingips"),
            ("security_group", "securitygroups"),
            ("security_group_rule", "securitygrouprules"),
            ("rbac_policy", "networkrbacs"),
            ("trunk", "trunks"),
        ] {
            let sql = format!("SELECT COUNT(*) FROM {tbl} WHERE project_id = ?");
            let cnt: i64 = sqlx::query_scalar(&sql)
                .bind(project_id)
                .fetch_one(&self.pool)
                .await
                .unwrap_or(0);
            map.insert(key.to_string(), cnt);
        }
        Ok(map)
    }

    // --- DB Agents (VPN Agent, etc.) ---

    pub async fn list_db_agents(&self) -> Result<Vec<AgentRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, agent_type, `binary`, topic, host, admin_state_up, created_at, started_at,
                    heartbeat_timestamp, description, configurations, availability_zone, resources_synced
             FROM agents ORDER BY host, agent_type",
        )
        .fetch_all(&self.pool)
        .await?;
        let now = Utc::now().naive_utc();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let hb: Option<chrono::NaiveDateTime> = r.try_get("heartbeat_timestamp")?;
            let alive = hb.map(|t| (now - t).num_seconds() <= 120).unwrap_or(false);
            let cfg_str: Option<String> = r.try_get("configurations")?;
            out.push(AgentRecord {
                id: r.try_get("id")?,
                agent_type: r.try_get("agent_type")?,
                binary: r.try_get("binary")?,
                topic: r.try_get("topic")?,
                host: r.try_get("host")?,
                admin_state_up: r.try_get::<Option<i8>, _>("admin_state_up")?.unwrap_or(1) != 0,
                alive,
                created_at: r.try_get("created_at")?,
                started_at: r.try_get("started_at")?,
                heartbeat_timestamp: hb,
                description: r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                configurations: cfg_str
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or_else(|| json!({})),
                availability_zone: r.try_get("availability_zone")?,
                resources_synced: r.try_get::<Option<i8>, _>("resources_synced")?.map(|v| v != 0),
            });
        }
        Ok(out)
    }

    pub async fn update_db_agent(
        &self,
        id: &str,
        admin_state_up: Option<bool>,
        description: Option<&str>,
    ) -> Result<AgentRecord, DbError> {
        let cur = self
            .list_db_agents()
            .await?
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| DbError::NotFound(format!("Agent {id}")))?;
        sqlx::query::<MySql>(
            "UPDATE agents SET admin_state_up = ?, description = ? WHERE id = ?",
        )
        .bind(if admin_state_up.unwrap_or(cur.admin_state_up) { 1i8 } else { 0i8 })
        .bind(description.unwrap_or(&cur.description))
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.list_db_agents()
            .await?
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| DbError::NotFound(format!("Agent {id}")))
    }

    pub async fn delete_db_agent(&self, id: &str) -> Result<(), DbError> {
        let res = sqlx::query::<MySql>("DELETE FROM agents WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("Agent {id}")));
        }
        Ok(())
    }

    // --- DHCP & L3 Agent Scheduler Bindings ---

    pub async fn list_network_dhcp_agent_ids(&self, network_id: &str) -> Result<Vec<String>, DbError> {
        let rows = sqlx::query(
            "SELECT dhcp_agent_id FROM networkdhcpagentbindings WHERE network_id = ?",
        )
        .bind(network_id)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        Ok(rows
            .into_iter()
            .filter_map(|r| r.try_get::<String, _>("dhcp_agent_id").ok())
            .collect())
    }

    pub async fn list_agent_dhcp_network_ids(&self, agent_id: &str) -> Result<Vec<String>, DbError> {
        let rows = sqlx::query(
            "SELECT network_id FROM networkdhcpagentbindings WHERE dhcp_agent_id = ?",
        )
        .bind(agent_id)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        Ok(rows
            .into_iter()
            .filter_map(|r| r.try_get::<String, _>("network_id").ok())
            .collect())
    }

    pub async fn add_network_to_dhcp_agent(
        &self,
        agent_id: &str,
        network_id: &str,
    ) -> Result<(), DbError> {
        let _ = self.get_network(network_id).await?;
        sqlx::query::<MySql>(
            "INSERT IGNORE INTO networkdhcpagentbindings (network_id, dhcp_agent_id, binding_index)
             VALUES (?, ?, 1)",
        )
        .bind(network_id)
        .bind(agent_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(())
    }

    pub async fn remove_network_from_dhcp_agent(
        &self,
        agent_id: &str,
        network_id: &str,
    ) -> Result<(), DbError> {
        let res = sqlx::query::<MySql>(
            "DELETE FROM networkdhcpagentbindings WHERE dhcp_agent_id = ? AND network_id = ?",
        )
        .bind(agent_id)
        .bind(network_id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!(
                "DHCP binding agent={agent_id} network={network_id}"
            )));
        }
        Ok(())
    }

    pub async fn list_router_l3_agent_ids(&self, router_id: &str) -> Result<Vec<String>, DbError> {
        let rows = sqlx::query(
            "SELECT l3_agent_id FROM routerl3agentbindings WHERE router_id = ?",
        )
        .bind(router_id)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        Ok(rows
            .into_iter()
            .filter_map(|r| r.try_get::<String, _>("l3_agent_id").ok())
            .collect())
    }

    pub async fn list_agent_l3_router_ids(&self, agent_id: &str) -> Result<Vec<String>, DbError> {
        let rows = sqlx::query(
            "SELECT router_id FROM routerl3agentbindings WHERE l3_agent_id = ?",
        )
        .bind(agent_id)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        Ok(rows
            .into_iter()
            .filter_map(|r| r.try_get::<String, _>("router_id").ok())
            .collect())
    }

    pub async fn add_router_to_l3_agent(
        &self,
        agent_id: &str,
        router_id: &str,
    ) -> Result<(), DbError> {
        let _ = self.get_router(router_id).await?;
        sqlx::query::<MySql>(
            "INSERT IGNORE INTO routerl3agentbindings (router_id, l3_agent_id, binding_index)
             VALUES (?, ?, 1)",
        )
        .bind(router_id)
        .bind(agent_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(())
    }

    pub async fn remove_router_from_l3_agent(
        &self,
        agent_id: &str,
        router_id: &str,
    ) -> Result<(), DbError> {
        let res = sqlx::query::<MySql>(
            "DELETE FROM routerl3agentbindings WHERE l3_agent_id = ? AND router_id = ?",
        )
        .bind(agent_id)
        .bind(router_id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!(
                "L3 binding agent={agent_id} router={router_id}"
            )));
        }
        Ok(())
    }

    // --- Flavors & Service Profiles ---

    pub async fn list_flavors(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query("SELECT id, name, description, enabled, service_type FROM flavors")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            let sp_rows = sqlx::query(
                "SELECT service_profile_id FROM flavorserviceprofilebindings WHERE flavor_id = ?",
            )
            .bind(&id)
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
            let sps: Vec<String> = sp_rows
                .into_iter()
                .filter_map(|x| x.try_get("service_profile_id").ok())
                .collect();
            out.push(json!({
                "id": id,
                "name": r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                "enabled": r.try_get::<Option<i8>, _>("enabled")?.unwrap_or(1) != 0,
                "service_type": r.try_get::<String, _>("service_type")?,
                "service_profiles": sps
            }));
        }
        Ok(out)
    }

    pub async fn get_flavor(&self, id: &str) -> Result<Value, DbError> {
        self.list_flavors()
            .await?
            .into_iter()
            .find(|f| f["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("Flavor {id}")))
    }

    pub async fn create_flavor(
        &self,
        name: &str,
        description: &str,
        service_type: &str,
        enabled: bool,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO flavors (id, name, description, enabled, service_type) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(name)
        .bind(description)
        .bind(if enabled { 1i8 } else { 0i8 })
        .bind(service_type)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_flavor(&id).await
    }

    pub async fn update_flavor(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<Value, DbError> {
        let cur = self.get_flavor(id).await?;
        let n = name.unwrap_or(cur["name"].as_str().unwrap_or_default());
        let d = description.unwrap_or(cur["description"].as_str().unwrap_or_default());
        let e = enabled.unwrap_or(cur["enabled"].as_bool().unwrap_or(true));
        sqlx::query::<MySql>("UPDATE flavors SET name = ?, description = ?, enabled = ? WHERE id = ?")
            .bind(n)
            .bind(d)
            .bind(if e { 1i8 } else { 0i8 })
            .bind(id)
            .execute(&self.pool)
            .await?;
        self.get_flavor(id).await
    }

    pub async fn delete_flavor(&self, id: &str) -> Result<(), DbError> {
        let in_use: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM routers WHERE flavor_id = ?")
            .bind(id)
            .fetch_one(&self.pool)
            .await?;
        if in_use > 0 {
            return Err(DbError::Conflict(format!(
                "Flavor {id} is currently in use by one or more routers"
            )));
        }
        sqlx::query::<MySql>("DELETE FROM flavorserviceprofilebindings WHERE flavor_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        let res = sqlx::query::<MySql>("DELETE FROM flavors WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("Flavor {id}")));
        }
        Ok(())
    }

    pub async fn associate_flavor_service_profile(
        &self,
        flavor_id: &str,
        service_profile_id: &str,
    ) -> Result<Value, DbError> {
        let _ = self.get_flavor(flavor_id).await?;
        let _ = self.get_service_profile(service_profile_id).await?;
        sqlx::query::<MySql>(
            "INSERT INTO flavorserviceprofilebindings (service_profile_id, flavor_id) VALUES (?, ?)",
        )
        .bind(service_profile_id)
        .bind(flavor_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(json!({
            "id": service_profile_id,
            "flavor_id": flavor_id,
            "service_profile_id": service_profile_id,
        }))
    }

    pub async fn disassociate_flavor_service_profile(
        &self,
        flavor_id: &str,
        service_profile_id: &str,
    ) -> Result<(), DbError> {
        let _ = self.get_flavor(flavor_id).await?;
        let res = sqlx::query::<MySql>(
            "DELETE FROM flavorserviceprofilebindings WHERE flavor_id = ? AND service_profile_id = ?",
        )
        .bind(flavor_id)
        .bind(service_profile_id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!(
                "ServiceProfile {service_profile_id} on Flavor {flavor_id}"
            )));
        }
        Ok(())
    }

    pub async fn list_service_profiles(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query("SELECT id, description, driver, enabled, metainfo FROM serviceprofiles")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                "driver": r.try_get::<String, _>("driver")?,
                "enabled": r.try_get::<Option<i8>, _>("enabled")?.unwrap_or(1) != 0,
                "metainfo": r.try_get::<Option<String>, _>("metainfo")?.unwrap_or_default()
            }));
        }
        Ok(out)
    }

    pub async fn get_service_profile(&self, id: &str) -> Result<Value, DbError> {
        self.list_service_profiles()
            .await?
            .into_iter()
            .find(|sp| sp["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("ServiceProfile {id}")))
    }

    pub async fn create_service_profile(
        &self,
        description: &str,
        driver: &str,
        enabled: bool,
        metainfo: &str,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO serviceprofiles (id, description, driver, enabled, metainfo) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(description)
        .bind(driver)
        .bind(if enabled { 1i8 } else { 0i8 })
        .bind(metainfo)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_service_profile(&id).await
    }

    pub async fn update_service_profile(
        &self,
        id: &str,
        description: Option<&str>,
        enabled: Option<bool>,
        metainfo: Option<&str>,
    ) -> Result<Value, DbError> {
        let cur = self.get_service_profile(id).await?;
        let d = description.unwrap_or(cur["description"].as_str().unwrap_or_default());
        let e = enabled.unwrap_or(cur["enabled"].as_bool().unwrap_or(true));
        let m = metainfo.unwrap_or(cur["metainfo"].as_str().unwrap_or_default());
        sqlx::query::<MySql>(
            "UPDATE serviceprofiles SET description = ?, enabled = ?, metainfo = ? WHERE id = ?",
        )
        .bind(d)
        .bind(if e { 1i8 } else { 0i8 })
        .bind(m)
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.get_service_profile(id).await
    }

    pub async fn delete_service_profile(&self, id: &str) -> Result<(), DbError> {
        let _ = sqlx::query::<MySql>(
            "DELETE FROM flavorserviceprofilebindings WHERE service_profile_id = ?",
        )
        .bind(id)
        .execute(&self.pool)
        .await;
        let res = sqlx::query::<MySql>("DELETE FROM serviceprofiles WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("ServiceProfile {id}")));
        }
        Ok(())
    }
}
