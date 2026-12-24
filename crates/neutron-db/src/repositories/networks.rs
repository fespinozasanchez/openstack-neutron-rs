use crate::{
    error::{DbError, map_conflict},
    models::{NetworkRecord, SegmentRecord},
    store::NeutronStore,
};
use serde_json::{Value, json};
use sqlx::{MySql, Row};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

impl NeutronStore {
    pub async fn list_networks(&self) -> Result<Vec<NetworkRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT n.id, n.project_id, n.name, n.status, n.admin_state_up, n.vlan_transparent,
                    n.standard_attr_id, n.availability_zone_hints, n.mtu, n.qinq,
                    sa.revision_number, sa.description, sa.created_at, sa.updated_at,
                    en.network_id AS ext_id, en.is_default,
                    nsb.port_security_enabled,
                    ndd.dns_domain,
                    qnp.policy_id AS qos_policy_id
             FROM networks n
             JOIN standardattributes sa ON sa.id = n.standard_attr_id
             LEFT JOIN externalnetworks en ON en.network_id = n.id
             LEFT JOIN networksecuritybindings nsb ON nsb.network_id = n.id
             LEFT JOIN networkdnsdomains ndd ON ndd.network_id = n.id
             LEFT JOIN qos_network_policy_bindings qnp ON qnp.network_id = n.id
             ORDER BY sa.created_at DESC, n.id",
        )
        .fetch_all(&self.pool)
        .await?;

        let shared_rows = sqlx::query(
            "SELECT DISTINCT object_id FROM networkrbacs WHERE action = 'access_as_shared' AND target_project = '*'",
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

        let sub_rows = sqlx::query("SELECT id, network_id FROM subnets ORDER BY id")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut subs_by_net: HashMap<String, Vec<String>> = HashMap::new();
        for r in sub_rows {
            let sid: String = r.try_get("id")?;
            let nid: String = r.try_get("network_id")?;
            subs_by_net.entry(nid).or_default().push(sid);
        }

        let seg_rows = sqlx::query(
            "SELECT id, network_id, network_type, physical_network, segmentation_id, name, segment_index
             FROM networksegments ORDER BY segment_index ASC",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut segs_by_net: HashMap<String, Vec<SegmentRecord>> = HashMap::new();
        for r in seg_rows {
            let nid: String = r.try_get("network_id")?;
            segs_by_net.entry(nid.clone()).or_default().push(SegmentRecord {
                id: r.try_get("id")?,
                network_id: nid,
                network_type: r.try_get("network_type")?,
                physical_network: r.try_get("physical_network")?,
                segmentation_id: r.try_get("segmentation_id")?,
                name: r.try_get("name")?,
                segment_index: r.try_get::<Option<i32>, _>("segment_index")?.unwrap_or(0),
            });
        }

        let tags_map = self.load_tags_map().await.unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            let std_id: i64 = r.try_get("standard_attr_id")?;
            let az_raw: Option<String> = r.try_get("availability_zone_hints")?;
            let az_hints: Vec<String> = az_raw
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            out.push(NetworkRecord {
                id: id.clone(),
                project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                name: r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                status: r.try_get::<Option<String>, _>("status")?.unwrap_or_else(|| "ACTIVE".into()),
                admin_state_up: r.try_get::<Option<i8>, _>("admin_state_up")?.unwrap_or(1) != 0,
                shared: shared_set.contains(&id),
                external: r.try_get::<Option<String>, _>("ext_id")?.is_some(),
                is_default: r.try_get::<Option<i8>, _>("is_default")?.unwrap_or(0) != 0,
                mtu: r.try_get::<Option<i32>, _>("mtu")?.unwrap_or(1500),
                port_security_enabled: r.try_get::<Option<i8>, _>("port_security_enabled")?.unwrap_or(1) != 0,
                vlan_transparent: r.try_get::<Option<i8>, _>("vlan_transparent")?.map(|v| v != 0),
                qinq: r.try_get::<Option<i8>, _>("qinq")?.map(|v| v != 0),
                dns_domain: r.try_get("dns_domain")?,
                qos_policy_id: r.try_get("qos_policy_id")?,
                availability_zone_hints: az_hints,
                subnets: subs_by_net.remove(&id).unwrap_or_default(),
                segments: segs_by_net.remove(&id).unwrap_or_default(),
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

    pub async fn get_network(&self, id: &str) -> Result<NetworkRecord, DbError> {
        self.list_networks()
            .await?
            .into_iter()
            .find(|n| n.id == id)
            .ok_or_else(|| DbError::NotFound(format!("Network {id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_network(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        admin_state_up: bool,
        shared: bool,
        external: bool,
        mtu: i32,
        port_security_enabled: bool,
        network_type: &str,
        physical_network: Option<&str>,
        segmentation_id: Option<i32>,
        dns_domain: Option<&str>,
        qos_policy_id: Option<&str>,
    ) -> Result<NetworkRecord, DbError> {
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("networks", description).await?;
        sqlx::query::<MySql>(
            "INSERT INTO networks
             (project_id, id, name, status, admin_state_up, standard_attr_id, availability_zone_hints, mtu)
             VALUES (?, ?, ?, 'ACTIVE', ?, ?, '[]', ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(if admin_state_up { 1i8 } else { 0i8 })
        .bind(std_id)
        .bind(mtu)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;

        let _ = sqlx::query::<MySql>(
            "INSERT INTO networksecuritybindings (network_id, port_security_enabled) VALUES (?, ?)",
        )
        .bind(&id)
        .bind(if port_security_enabled { 1i8 } else { 0i8 })
        .execute(&self.pool)
        .await;

        if external {
            let _ = sqlx::query::<MySql>(
                "INSERT INTO externalnetworks (network_id, is_default) VALUES (?, 0)",
            )
            .bind(&id)
            .execute(&self.pool)
            .await;
            let _ = sqlx::query::<MySql>(
                "INSERT INTO networkrbacs (id, object_id, project_id, target_project, action)
                 VALUES (?, ?, ?, '*', 'access_as_external')",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(&id)
            .bind(project_id)
            .execute(&self.pool)
            .await;
        }
        if shared {
            let _ = sqlx::query::<MySql>(
                "INSERT INTO networkrbacs (id, object_id, project_id, target_project, action)
                 VALUES (?, ?, ?, '*', 'access_as_shared')",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(&id)
            .bind(project_id)
            .execute(&self.pool)
            .await;
        }
        if let Some(dns) = dns_domain.filter(|s| !s.is_empty()) {
            let _ = sqlx::query::<MySql>(
                "INSERT INTO networkdnsdomains (network_id, dns_domain) VALUES (?, ?)",
            )
            .bind(&id)
            .bind(dns)
            .execute(&self.pool)
            .await;
        }
        if let Some(q) = qos_policy_id.filter(|s| !s.is_empty()) {
            let _ = sqlx::query::<MySql>(
                "INSERT INTO qos_network_policy_bindings (policy_id, network_id) VALUES (?, ?)",
            )
            .bind(q)
            .bind(&id)
            .execute(&self.pool)
            .await;
        }

        // Allocate segment
        let seg_id = match (network_type, segmentation_id) {
            (_, Some(s)) => Some(s),
            ("geneve", None) => {
                let row = sqlx::query(
                    "SELECT geneve_vni FROM ml2_geneve_allocations WHERE allocated = 0 LIMIT 1",
                )
                .fetch_optional(&self.pool)
                .await
                .ok()
                .flatten();
                if let Some(r) = row {
                    let vni: i32 = r.try_get("geneve_vni")?;
                    let _ = sqlx::query::<MySql>(
                        "UPDATE ml2_geneve_allocations SET allocated = 1 WHERE geneve_vni = ?",
                    )
                    .bind(vni)
                    .execute(&self.pool)
                    .await;
                    Some(vni)
                } else {
                    Some(100)
                }
            }
            _ => None,
        };
        let seg_std = self.create_standard_attr("networksegments", "").await?;
        let _ = sqlx::query::<MySql>(
            "INSERT INTO networksegments
             (id, network_id, network_type, physical_network, segmentation_id, is_dynamic, segment_index, standard_attr_id)
             VALUES (?, ?, ?, ?, ?, 0, 0, ?)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&id)
        .bind(network_type)
        .bind(physical_network)
        .bind(seg_id)
        .bind(seg_std)
        .execute(&self.pool)
        .await;

        self.get_network(&id).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_network(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        admin_state_up: Option<bool>,
        shared: Option<bool>,
        external: Option<bool>,
        mtu: Option<i32>,
        port_security_enabled: Option<bool>,
        dns_domain: Option<Option<&str>>,
        qos_policy_id: Option<Option<&str>>,
    ) -> Result<NetworkRecord, DbError> {
        let cur = self.get_network(id).await?;
        sqlx::query::<MySql>(
            "UPDATE networks SET name = ?, admin_state_up = ?, mtu = ? WHERE id = ?",
        )
        .bind(name.unwrap_or(&cur.name))
        .bind(if admin_state_up.unwrap_or(cur.admin_state_up) { 1i8 } else { 0i8 })
        .bind(mtu.unwrap_or(cur.mtu))
        .bind(id)
        .execute(&self.pool)
        .await?;

        if let Some(ps) = port_security_enabled {
            let _ = sqlx::query::<MySql>(
                "INSERT INTO networksecuritybindings (network_id, port_security_enabled)
                 VALUES (?, ?) ON DUPLICATE KEY UPDATE port_security_enabled = VALUES(port_security_enabled)",
            )
            .bind(id)
            .bind(if ps { 1i8 } else { 0i8 })
            .execute(&self.pool)
            .await;
        }
        if let Some(sh) = shared {
            if sh && !cur.shared {
                let _ = sqlx::query::<MySql>(
                    "INSERT IGNORE INTO networkrbacs (id, object_id, project_id, target_project, action)
                     VALUES (?, ?, ?, '*', 'access_as_shared')",
                )
                .bind(Uuid::new_v4().to_string())
                .bind(id)
                .bind(&cur.project_id)
                .execute(&self.pool)
                .await;
            } else if !sh && cur.shared {
                let _ = sqlx::query::<MySql>(
                    "DELETE FROM networkrbacs WHERE object_id = ? AND action = 'access_as_shared' AND target_project = '*'",
                )
                .bind(id)
                .execute(&self.pool)
                .await;
            }
        }
        if let Some(ext) = external {
            if ext && !cur.external {
                let _ = sqlx::query::<MySql>(
                    "INSERT IGNORE INTO externalnetworks (network_id, is_default) VALUES (?, 0)",
                )
                .bind(id)
                .execute(&self.pool)
                .await;
            } else if !ext && cur.external {
                let _ = sqlx::query::<MySql>("DELETE FROM externalnetworks WHERE network_id = ?")
                    .bind(id)
                    .execute(&self.pool)
                    .await;
            }
        }
        if let Some(dns_opt) = dns_domain {
            match dns_opt.filter(|s| !s.is_empty()) {
                Some(dns) => {
                    sqlx::query::<MySql>(
                        "INSERT INTO networkdnsdomains (network_id, dns_domain)
                         VALUES (?, ?) ON DUPLICATE KEY UPDATE dns_domain = VALUES(dns_domain)",
                    )
                    .bind(id)
                    .bind(dns)
                    .execute(&self.pool)
                    .await?;
                }
                None => {
                    sqlx::query::<MySql>("DELETE FROM networkdnsdomains WHERE network_id = ?")
                        .bind(id)
                        .execute(&self.pool)
                        .await?;
                }
            }
        }
        if let Some(qos_opt) = qos_policy_id {
            sqlx::query::<MySql>("DELETE FROM qos_network_policy_bindings WHERE network_id = ?")
                .bind(id)
                .execute(&self.pool)
                .await?;
            if let Some(q) = qos_opt.filter(|s| !s.is_empty()) {
                sqlx::query::<MySql>(
                    "INSERT INTO qos_network_policy_bindings (policy_id, network_id) VALUES (?, ?)",
                )
                .bind(q)
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(map_conflict)?;
            }
        }
        self.bump_standard_attr(cur.standard_attr_id, description).await?;
        self.get_network(id).await
    }

    pub async fn delete_network(&self, id: &str) -> Result<(), DbError> {
        let cur = self.get_network(id).await?;
        let port_cnt: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ports WHERE network_id = ? AND device_owner NOT IN ('network:dhcp', 'network:distributed')",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        if port_cnt > 0 {
            return Err(DbError::Conflict(format!(
                "Unable to complete operation on network {id}. There are one or more ports still in use on the network."
            )));
        }
        // Release geneve allocations
        for seg in &cur.segments {
            if seg.network_type == "geneve" {
                if let Some(vni) = seg.segmentation_id {
                    sqlx::query::<MySql>(
                        "UPDATE ml2_geneve_allocations SET allocated = 0 WHERE geneve_vni = ?",
                    )
                    .bind(vni)
                    .execute(&self.pool)
                    .await?;
                }
            }
        }
        // Properly cascade-delete remaining DHCP/distributed ports and subnets
        // using their own repository methods so child FK rows and standard_attrs
        // are cleaned up 1:1 with Python Neutron.
        let orphan_port_ids: Vec<String> =
            sqlx::query_scalar("SELECT id FROM ports WHERE network_id = ?")
                .bind(id)
                .fetch_all(&self.pool)
                .await?;
        for pid in orphan_port_ids {
            self.disassociate_floatingips_by_port(&pid).await?;
            self.delete_port(&pid).await?;
        }
        let subnet_ids: Vec<String> =
            sqlx::query_scalar("SELECT id FROM subnets WHERE network_id = ?")
                .bind(id)
                .fetch_all(&self.pool)
                .await?;
        for sid in subnet_ids {
            self.delete_subnet(&sid).await?;
        }
        sqlx::query::<MySql>("DELETE FROM networkdnsdomains WHERE network_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM qos_network_policy_bindings WHERE network_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM networkdhcpagentbindings WHERE network_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM bgp_speaker_network_bindings WHERE network_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM networksegments WHERE network_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM externalnetworks WHERE network_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM networksecuritybindings WHERE network_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM networkrbacs WHERE object_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM networks WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        self.delete_standard_attr(cur.standard_attr_id).await?;
        Ok(())
    }

    pub async fn list_segments(&self) -> Result<Vec<SegmentRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT id, network_id, network_type, physical_network, segmentation_id, name, segment_index
             FROM networksegments ORDER BY segment_index ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(SegmentRecord {
                id: r.try_get("id")?,
                network_id: r.try_get("network_id")?,
                network_type: r.try_get("network_type")?,
                physical_network: r.try_get("physical_network")?,
                segmentation_id: r.try_get("segmentation_id")?,
                name: r.try_get("name")?,
                segment_index: r.try_get::<Option<i32>, _>("segment_index")?.unwrap_or(0),
            });
        }
        Ok(out)
    }

    pub async fn get_segment(&self, id: &str) -> Result<SegmentRecord, DbError> {
        self.list_segments()
            .await?
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| DbError::NotFound(format!("Segment {id}")))
    }

    pub async fn create_segment(
        &self,
        network_id: &str,
        network_type: &str,
        physical_network: Option<&str>,
        segmentation_id: Option<i32>,
        name: Option<&str>,
        description: &str,
    ) -> Result<SegmentRecord, DbError> {
        let _ = self.get_network(network_id).await?;
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("networksegments", description).await?;
        sqlx::query::<MySql>(
            "INSERT INTO networksegments
             (id, network_id, network_type, physical_network, segmentation_id, name, is_dynamic, segment_index, standard_attr_id)
             VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?)",
        )
        .bind(&id)
        .bind(network_id)
        .bind(network_type)
        .bind(physical_network)
        .bind(segmentation_id)
        .bind(name)
        .bind(std_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_segment(&id).await
    }

    pub async fn update_segment(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
    ) -> Result<SegmentRecord, DbError> {
        let cur = self.get_segment(id).await?;
        let new_name = name.map(String::from).or(cur.name);
        sqlx::query::<MySql>("UPDATE networksegments SET name = ? WHERE id = ?")
            .bind(new_name.as_deref())
            .bind(id)
            .execute(&self.pool)
            .await?;
        if let Ok(std_id) = self.resolve_standard_attr_id("networksegments", id).await {
            let _ = self.bump_standard_attr(std_id, description).await;
        }
        self.get_segment(id).await
    }

    pub async fn delete_segment(&self, id: &str) -> Result<(), DbError> {
        let std_id = self.resolve_standard_attr_id("networksegments", id).await.ok();
        let res = sqlx::query::<MySql>("DELETE FROM networksegments WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("Segment {id}")));
        }
        if let Some(sid) = std_id {
            let _ = self.delete_standard_attr(sid).await;
        }
        Ok(())
    }

    pub async fn get_auto_allocated_topology(&self, project_id: &str) -> Result<Value, DbError> {
        let row = sqlx::query(
            "SELECT project_id, network_id, router_id FROM auto_allocated_topologies WHERE project_id = ?",
        )
        .bind(project_id)
        .fetch_optional(&self.pool)
        .await
        .unwrap_or(None);
        if let Some(r) = row {
            let net_id: String = r.try_get("network_id")?;
            return Ok(json!({
                "id": net_id,
                "tenant_id": project_id,
                "project_id": project_id
            }));
        }
        Err(DbError::NotFound(format!("Auto-allocated topology for project {project_id}")))
    }

    pub async fn delete_auto_allocated_topology(&self, project_id: &str) -> Result<(), DbError> {
        let res = sqlx::query::<MySql>(
            "DELETE FROM auto_allocated_topologies WHERE project_id = ?",
        )
        .bind(project_id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("Auto-allocated topology for project {project_id}")));
        }
        Ok(())
    }

    pub async fn network_ip_availabilities(&self) -> Result<Vec<Value>, DbError> {
        let nets = self.list_networks().await?;
        let subs = self.list_subnets().await?;
        let ip_rows = sqlx::query("SELECT subnet_id, COUNT(*) AS cnt FROM ipallocations GROUP BY subnet_id")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut used_by_sub: HashMap<String, i64> = HashMap::new();
        for r in ip_rows {
            used_by_sub.insert(r.try_get("subnet_id")?, r.try_get("cnt")?);
        }

        let mut out = Vec::with_capacity(nets.len());
        for n in nets {
            let mut total_ips: i64 = 0;
            let mut used_ips: i64 = 0;
            let mut sub_avails = Vec::new();
            for s in subs.iter().filter(|x| x.network_id == n.id) {
                let u = *used_by_sub.get(&s.id).unwrap_or(&0);
                let t: i64 = s
                    .cidr
                    .parse::<ipnet::IpNet>()
                    .map(|net| match net {
                        ipnet::IpNet::V4(v4) => {
                            let host_bits = 32 - v4.prefix_len();
                            if host_bits >= 2 {
                                (1i64 << host_bits) - 2
                            } else {
                                1
                            }
                        }
                        ipnet::IpNet::V6(_) => i64::MAX / 2,
                    })
                    .unwrap_or(0);
                total_ips = total_ips.saturating_add(t);
                used_ips = used_ips.saturating_add(u);
                sub_avails.push(json!({
                    "subnet_id": s.id,
                    "subnet_name": s.name,
                    "ip_version": s.ip_version,
                    "cidr": s.cidr,
                    "total_ips": t,
                    "used_ips": u
                }));
            }
            out.push(json!({
                "network_id": n.id,
                "network_name": n.name,
                "tenant_id": n.project_id,
                "project_id": n.project_id,
                "total_ips": total_ips,
                "used_ips": used_ips,
                "subnet_ip_availability": sub_avails
            }));
        }
        Ok(out)
    }
}
