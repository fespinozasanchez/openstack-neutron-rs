use crate::{
    error::{DbError, map_conflict},
    models::{AddressGroupRecord, SecurityGroupRecord, SecurityGroupRuleRecord},
    store::NeutronStore,
};
use serde_json::{Value, json};
use sqlx::{MySql, Row};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

impl NeutronStore {
    pub async fn list_rbac_shared_sg_ids_for_project(
        &self,
        project_id: &str,
    ) -> Result<HashSet<String>, DbError> {
        let rows = sqlx::query(
            "SELECT DISTINCT object_id FROM securitygrouprbacs WHERE action = 'access_as_shared' AND (target_project = '*' OR target_project = ?)",
        )
        .bind(project_id)
        .fetch_all(&self.pool)
        .await?;
        let mut set = HashSet::new();
        for r in rows {
            if let Ok(id) = r.try_get::<String, _>("object_id") {
                set.insert(id);
            }
        }
        Ok(set)
    }

    pub async fn list_security_groups(&self) -> Result<Vec<SecurityGroupRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT sg.id, sg.project_id, sg.name, sg.stateful, sg.standard_attr_id,
                    sa.revision_number, sa.description, sa.created_at, sa.updated_at
             FROM securitygroups sg
             JOIN standardattributes sa ON sa.id = sg.standard_attr_id
             ORDER BY sa.created_at DESC, sg.id",
        )
        .fetch_all(&self.pool)
        .await?;

        let shared_rows = sqlx::query(
            "SELECT DISTINCT object_id FROM securitygrouprbacs WHERE action = 'access_as_shared' AND target_project = '*'",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut shared_set: HashSet<String> = HashSet::new();
        for r in shared_rows {
            if let Ok(id) = r.try_get::<String, _>("object_id") {
                shared_set.insert(id);
            }
        }

        let all_rules = self.list_security_group_rules().await?;
        let mut rules_by_sg: HashMap<String, Vec<SecurityGroupRuleRecord>> = HashMap::new();
        for rule in all_rules {
            rules_by_sg.entry(rule.security_group_id.clone()).or_default().push(rule);
        }

        let tags_map = self.load_tags_map().await.unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            let std_id: i64 = r.try_get("standard_attr_id")?;
            out.push(SecurityGroupRecord {
                id: id.clone(),
                project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                name: r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                stateful: r.try_get::<Option<i8>, _>("stateful")?.unwrap_or(1) != 0,
                shared: shared_set.contains(&id),
                rules: rules_by_sg.remove(&id).unwrap_or_default(),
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

    pub async fn get_security_group(&self, id: &str) -> Result<SecurityGroupRecord, DbError> {
        self.list_security_groups()
            .await?
            .into_iter()
            .find(|g| g.id == id)
            .ok_or_else(|| DbError::NotFound(format!("SecurityGroup {id}")))
    }

    pub async fn ensure_default_security_group(&self, project_id: &str) -> Result<SecurityGroupRecord, DbError> {
        let (sg, _created) = self.ensure_default_security_group_with_flag(project_id).await?;
        Ok(sg)
    }

    pub async fn ensure_default_security_group_with_flag(
        &self,
        project_id: &str,
    ) -> Result<(SecurityGroupRecord, bool), DbError> {
        let existing = sqlx::query(
            "SELECT security_group_id FROM default_security_group WHERE project_id = ? LIMIT 1",
        )
        .bind(project_id)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(row) = existing {
            let sg_id: String = row.try_get("security_group_id")?;
            return Ok((self.get_security_group(&sg_id).await?, false));
        }
        let sg = self
            .create_security_group(project_id, "default", "Default security group", true)
            .await?;
        // 1:1 with `securitygroups_db.py:_create_rules_from_template(default_sg=True)`:
        // Default security group also receives IPv4 + IPv6 ingress rules allowing intra-group traffic (`PARENT_SG`).
        for eth in ["IPv4", "IPv6"] {
            let _ = self
                .create_security_group_rule(
                    project_id,
                    &sg.id,
                    "ingress",
                    eth,
                    None,
                    None,
                    None,
                    None,
                    Some(&sg.id),
                    None,
                    "",
                )
                .await;
        }
        let _ = sqlx::query::<MySql>(
            "INSERT IGNORE INTO default_security_group (project_id, security_group_id) VALUES (?, ?)",
        )
        .bind(project_id)
        .bind(&sg.id)
        .execute(&self.pool)
        .await;
        let hydrated = self.get_security_group(&sg.id).await?;
        Ok((hydrated, true))
    }

    pub async fn create_security_group(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        stateful: bool,
    ) -> Result<SecurityGroupRecord, DbError> {
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("securitygroups", description).await?;
        sqlx::query::<MySql>(
            "INSERT INTO securitygroups (project_id, id, name, standard_attr_id, stateful)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(std_id)
        .bind(if stateful { 1i8 } else { 0i8 })
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;

        // Default egress rules for IPv4 and IPv6
        for eth in ["IPv4", "IPv6"] {
            let _ = self
                .create_security_group_rule(
                    project_id, &id, "egress", eth, None, None, None, None, None, None, "",
                )
                .await;
        }
        self.get_security_group(&id).await
    }

    pub async fn update_security_group(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        stateful: Option<bool>,
    ) -> Result<SecurityGroupRecord, DbError> {
        let cur = self.get_security_group(id).await?;
        sqlx::query::<MySql>("UPDATE securitygroups SET name = ?, stateful = ? WHERE id = ?")
            .bind(name.unwrap_or(&cur.name))
            .bind(if stateful.unwrap_or(cur.stateful) { 1i8 } else { 0i8 })
            .bind(id)
            .execute(&self.pool)
            .await?;
        self.bump_standard_attr(cur.standard_attr_id, description).await?;
        self.get_security_group(id).await
    }

    pub async fn delete_security_group(&self, id: &str) -> Result<Vec<(String, String)>, DbError> {
        let cur = self.get_security_group(id).await?;
        let is_default: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM default_security_group WHERE security_group_id = ?",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        if is_default > 0 {
            return Err(DbError::Conflict(format!(
                "Security group {id} is the default security group and cannot be deleted"
            )));
        }
        let in_use: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM securitygroupportbindings WHERE security_group_id = ?",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        if in_use > 0 {
            return Err(DbError::Conflict(format!("Security group {id} in use")));
        }
        let remote_rows = sqlx::query(
            "SELECT id, security_group_id FROM securitygrouprules
             WHERE remote_group_id = ? AND security_group_id != ?",
        )
        .bind(id)
        .bind(id)
        .fetch_all(&self.pool)
        .await?;
        let mut deleted_remote_rules = Vec::with_capacity(remote_rows.len());
        for r in remote_rows {
            deleted_remote_rules.push((
                r.try_get::<String, _>("id")?,
                r.try_get::<String, _>("security_group_id")?,
            ));
        }
        sqlx::query::<MySql>(
            "DELETE FROM securitygrouprules WHERE security_group_id = ? OR remote_group_id = ?",
        )
        .bind(id)
        .bind(id)
        .execute(&self.pool)
        .await?;
        sqlx::query::<MySql>("DELETE FROM securitygrouprbacs WHERE object_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM securitygroups WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        self.delete_standard_attr(cur.standard_attr_id).await?;
        Ok(deleted_remote_rules)
    }

    pub async fn list_security_group_rules(&self) -> Result<Vec<SecurityGroupRuleRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT r.id, r.project_id, r.security_group_id, r.direction, r.ethertype,
                    r.protocol, r.port_range_min, r.port_range_max, r.remote_ip_prefix,
                    r.remote_group_id, r.remote_address_group_id, r.standard_attr_id,
                    sa.revision_number, sa.description, sa.created_at, sa.updated_at
             FROM securitygrouprules r
             JOIN standardattributes sa ON sa.id = r.standard_attr_id
             ORDER BY sa.created_at DESC, r.id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(SecurityGroupRuleRecord {
                id: r.try_get("id")?,
                project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                security_group_id: r.try_get("security_group_id")?,
                direction: r.try_get("direction")?,
                ethertype: r.try_get("ethertype")?,
                protocol: r.try_get("protocol")?,
                port_range_min: r.try_get("port_range_min")?,
                port_range_max: r.try_get("port_range_max")?,
                remote_ip_prefix: r.try_get("remote_ip_prefix")?,
                remote_group_id: r.try_get("remote_group_id")?,
                remote_address_group_id: r.try_get("remote_address_group_id")?,
                standard_attr_id: r.try_get("standard_attr_id")?,
                revision_number: r.try_get::<Option<i64>, _>("revision_number")?.unwrap_or(0),
                description: r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                created_at: r.try_get("created_at")?,
                updated_at: r.try_get("updated_at")?,
            });
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_security_group_rule(
        &self,
        project_id: &str,
        security_group_id: &str,
        direction: &str,
        ethertype: &str,
        protocol: Option<&str>,
        port_range_min: Option<i32>,
        port_range_max: Option<i32>,
        remote_ip_prefix: Option<&str>,
        remote_group_id: Option<&str>,
        remote_address_group_id: Option<&str>,
        description: &str,
    ) -> Result<SecurityGroupRuleRecord, DbError> {
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("securitygrouprules", description).await?;
        sqlx::query::<MySql>(
            "INSERT INTO securitygrouprules
             (project_id, id, security_group_id, remote_group_id, direction, ethertype, protocol,
              port_range_min, port_range_max, remote_ip_prefix, standard_attr_id, remote_address_group_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(security_group_id)
        .bind(remote_group_id)
        .bind(direction)
        .bind(ethertype)
        .bind(protocol)
        .bind(port_range_min)
        .bind(port_range_max)
        .bind(remote_ip_prefix)
        .bind(std_id)
        .bind(remote_address_group_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.list_security_group_rules()
            .await?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| DbError::NotFound(format!("SecurityGroupRule {id}")))
    }

    pub async fn delete_security_group_rule(&self, id: &str) -> Result<SecurityGroupRuleRecord, DbError> {
        let rule = self
            .list_security_group_rules()
            .await?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| DbError::NotFound(format!("SecurityGroupRule {id}")))?;
        sqlx::query::<MySql>("DELETE FROM securitygrouprules WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        self.delete_standard_attr(rule.standard_attr_id).await?;
        Ok(rule)
    }

    // --- Address Groups ---

    pub async fn list_address_groups(&self) -> Result<Vec<AddressGroupRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT ag.id, ag.project_id, ag.name, ag.standard_attr_id,
                    sa.revision_number, sa.description, sa.created_at, sa.updated_at
             FROM address_groups ag
             JOIN standardattributes sa ON sa.id = ag.standard_attr_id
             ORDER BY sa.created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        let a_rows = sqlx::query("SELECT address_group_id, address FROM address_associations")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut addrs_by_ag: HashMap<String, Vec<String>> = HashMap::new();
        for r in a_rows {
            let gid: String = r.try_get("address_group_id")?;
            addrs_by_ag.entry(gid).or_default().push(r.try_get("address")?);
        }
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            out.push(AddressGroupRecord {
                id: id.clone(),
                project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                name: r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                addresses: addrs_by_ag.remove(&id).unwrap_or_default(),
                standard_attr_id: r.try_get("standard_attr_id")?,
                revision_number: r.try_get::<Option<i64>, _>("revision_number")?.unwrap_or(0),
                description: r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                created_at: r.try_get("created_at")?,
                updated_at: r.try_get("updated_at")?,
            });
        }
        Ok(out)
    }

    pub async fn create_address_group(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        addresses: &[String],
    ) -> Result<AddressGroupRecord, DbError> {
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("address_groups", description).await?;
        sqlx::query::<MySql>(
            "INSERT INTO address_groups (project_id, id, name, standard_attr_id) VALUES (?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(std_id)
        .execute(&self.pool)
        .await?;
        for addr in addresses {
            let _ = sqlx::query::<MySql>(
                "INSERT IGNORE INTO address_associations (address, address_group_id) VALUES (?, ?)",
            )
            .bind(addr)
            .bind(&id)
            .execute(&self.pool)
            .await;
        }
        self.list_address_groups()
            .await?
            .into_iter()
            .find(|g| g.id == id)
            .ok_or_else(|| DbError::NotFound(format!("AddressGroup {id}")))
    }

    pub async fn mutate_address_group_addresses(
        &self,
        id: &str,
        addresses: &[String],
        add: bool,
    ) -> Result<AddressGroupRecord, DbError> {
        let cur = self
            .list_address_groups()
            .await?
            .into_iter()
            .find(|g| g.id == id)
            .ok_or_else(|| DbError::NotFound(format!("AddressGroup {id}")))?;
        for addr in addresses {
            if add {
                let _ = sqlx::query::<MySql>(
                    "INSERT IGNORE INTO address_associations (address, address_group_id) VALUES (?, ?)",
                )
                .bind(addr)
                .bind(id)
                .execute(&self.pool)
                .await;
            } else {
                let _ = sqlx::query::<MySql>(
                    "DELETE FROM address_associations WHERE address = ? AND address_group_id = ?",
                )
                .bind(addr)
                .bind(id)
                .execute(&self.pool)
                .await;
            }
        }
        self.bump_standard_attr(cur.standard_attr_id, None).await?;
        self.list_address_groups()
            .await?
            .into_iter()
            .find(|g| g.id == id)
            .ok_or_else(|| DbError::NotFound(format!("AddressGroup {id}")))
    }

    pub async fn get_address_group(&self, id: &str) -> Result<AddressGroupRecord, DbError> {
        self.list_address_groups()
            .await?
            .into_iter()
            .find(|g| g.id == id)
            .ok_or_else(|| DbError::NotFound(format!("AddressGroup {id}")))
    }

    pub async fn update_address_group(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
    ) -> Result<AddressGroupRecord, DbError> {
        let cur = self.get_address_group(id).await?;
        sqlx::query::<MySql>("UPDATE address_groups SET name = ? WHERE id = ?")
            .bind(name.unwrap_or(&cur.name))
            .bind(id)
            .execute(&self.pool)
            .await?;
        self.bump_standard_attr(cur.standard_attr_id, description).await?;
        self.get_address_group(id).await
    }

    pub async fn delete_address_group(&self, id: &str) -> Result<(), DbError> {
        let cur = self
            .list_address_groups()
            .await?
            .into_iter()
            .find(|g| g.id == id)
            .ok_or_else(|| DbError::NotFound(format!("AddressGroup {id}")))?;
        let _ = sqlx::query::<MySql>("DELETE FROM address_associations WHERE address_group_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await;
        sqlx::query::<MySql>("DELETE FROM address_groups WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        self.delete_standard_attr(cur.standard_attr_id).await?;
        Ok(())
    }

    // --- Default Security Group Rules ---

    pub async fn list_default_security_group_rules(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT r.id, r.direction, r.ethertype, r.protocol, r.port_range_min, r.port_range_max,
                    r.remote_ip_prefix, r.remote_group_id, r.remote_address_group_id,
                    r.used_in_default_sg, r.used_in_non_default_sg,
                    sa.description
             FROM securitygroupdefaultrules r
             LEFT JOIN standardattributes sa ON sa.id = r.standard_attr_id",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(json!({
                "id": r.try_get::<String, _>("id")?,
                "direction": r.try_get::<String, _>("direction")?,
                "ethertype": r.try_get::<String, _>("ethertype")?,
                "protocol": r.try_get::<Option<String>, _>("protocol")?,
                "port_range_min": r.try_get::<Option<i32>, _>("port_range_min")?,
                "port_range_max": r.try_get::<Option<i32>, _>("port_range_max")?,
                "remote_ip_prefix": r.try_get::<Option<String>, _>("remote_ip_prefix")?,
                "remote_group_id": r.try_get::<Option<String>, _>("remote_group_id")?,
                "remote_address_group_id": r.try_get::<Option<String>, _>("remote_address_group_id")?,
                "used_in_default_sg": r.try_get::<Option<i8>, _>("used_in_default_sg")?.unwrap_or(1) != 0,
                "used_in_non_default_sg": r.try_get::<Option<i8>, _>("used_in_non_default_sg")?.unwrap_or(0) != 0,
                "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default()
            }));
        }
        Ok(out)
    }

    pub async fn get_default_security_group_rule(&self, id: &str) -> Result<Value, DbError> {
        self.list_default_security_group_rules()
            .await?
            .into_iter()
            .find(|r| r["id"].as_str() == Some(id))
            .ok_or_else(|| DbError::NotFound(format!("DefaultSecurityGroupRule {id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_default_security_group_rule(
        &self,
        direction: &str,
        ethertype: &str,
        protocol: Option<&str>,
        port_range_min: Option<i32>,
        port_range_max: Option<i32>,
        remote_ip_prefix: Option<&str>,
        remote_group_id: Option<&str>,
        remote_address_group_id: Option<&str>,
        used_in_default_sg: bool,
        used_in_non_default_sg: bool,
        description: &str,
    ) -> Result<Value, DbError> {
        let id = Uuid::new_v4().to_string();
        let std_id = self
            .create_standard_attr("securitygroupdefaultrules", description)
            .await?;
        sqlx::query::<MySql>(
            "INSERT INTO securitygroupdefaultrules
             (id, direction, ethertype, protocol, port_range_min, port_range_max,
              remote_ip_prefix, remote_group_id, remote_address_group_id,
              used_in_default_sg, used_in_non_default_sg, standard_attr_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(direction)
        .bind(ethertype)
        .bind(protocol)
        .bind(port_range_min)
        .bind(port_range_max)
        .bind(remote_ip_prefix)
        .bind(remote_group_id)
        .bind(remote_address_group_id)
        .bind(if used_in_default_sg { 1i8 } else { 0i8 })
        .bind(if used_in_non_default_sg { 1i8 } else { 0i8 })
        .bind(std_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_default_security_group_rule(&id).await
    }

    pub async fn delete_default_security_group_rule(&self, id: &str) -> Result<(), DbError> {
        let std_id = self
            .resolve_standard_attr_id("securitygroupdefaultrules", id)
            .await
            .ok();
        let res = sqlx::query::<MySql>("DELETE FROM securitygroupdefaultrules WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("DefaultSecurityGroupRule {id}")));
        }
        if let Some(sid) = std_id {
            let _ = self.delete_standard_attr(sid).await;
        }
        Ok(())
    }
}
