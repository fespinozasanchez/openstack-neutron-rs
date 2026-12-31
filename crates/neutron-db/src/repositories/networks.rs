use crate::{
    error::{DbError, map_conflict},
    models::{NetworkRecord, SegmentRecord},
    store::NeutronStore,
};
use serde_json::{Value, json};
use sqlx::{MySql, Row};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// ML2 type-driver segment allocation configuration passed from `NeutronConfig`.
#[derive(Debug, Clone)]
pub struct Ml2AllocationConfig<'a> {
    pub type_drivers: &'a [String],
    pub flat_networks: &'a [String],
    pub network_vlan_ranges: &'a [String],
    pub geneve_vni_ranges: &'a [String],
    pub vxlan_vni_ranges: &'a [String],
    pub gre_tunnel_id_ranges: &'a [String],
}

impl Default for Ml2AllocationConfig<'static> {
    fn default() -> Self {
        Self {
            type_drivers: &[],
            flat_networks: &[],
            network_vlan_ranges: &[],
            geneve_vni_ranges: &[],
            vxlan_vni_ranges: &[],
            gre_tunnel_id_ranges: &[],
        }
    }
}

/// Parses numeric ML2 ranges like `"100:200"` or single IDs like `"100"` into `(min, max)` inclusive bounds.
pub fn parse_id_ranges(raw: &[String]) -> Result<Vec<(i32, i32)>, DbError> {
    let mut out = Vec::new();
    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (min, max) = match trimmed.split_once(':') {
            Some((min_s, max_s)) => {
                let min = min_s.trim().parse::<i32>().map_err(|_| {
                    DbError::BadRequest(format!("Invalid ML2 range minimum in '{trimmed}'"))
                })?;
                let max = max_s.trim().parse::<i32>().map_err(|_| {
                    DbError::BadRequest(format!("Invalid ML2 range maximum in '{trimmed}'"))
                })?;
                (min, max)
            }
            None => {
                let id = trimmed.parse::<i32>().map_err(|_| {
                    DbError::BadRequest(format!(
                        "Invalid ML2 segment range '{trimmed}': expected id or min:max"
                    ))
                })?;
                (id, id)
            }
        };
        if min > max || min < 1 {
            return Err(DbError::BadRequest(format!(
                "Invalid ML2 segment range '{trimmed}': min must be >= 1 and <= max"
            )));
        }
        out.push((min, max));
    }
    Ok(out)
}

/// Parses `network_vlan_ranges` entries (`"physnet"` or `"physnet:min:max"`).
pub fn parse_vlan_ranges(raw: &[String]) -> Result<Vec<(String, Option<(i32, i32)>)>, DbError> {
    let mut out = Vec::new();
    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        match parts.as_slice() {
            [phys] => {
                let name = phys.trim();
                if name.is_empty() {
                    return Err(DbError::BadRequest(format!(
                        "Invalid VLAN range '{trimmed}': empty physical_network"
                    )));
                }
                out.push((name.to_string(), None));
            }
            [phys, min_s, max_s] => {
                let name = phys.trim();
                let min = min_s.trim().parse::<i32>().map_err(|_| {
                    DbError::BadRequest(format!("Invalid VLAN range minimum in '{trimmed}'"))
                })?;
                let max = max_s.trim().parse::<i32>().map_err(|_| {
                    DbError::BadRequest(format!("Invalid VLAN range maximum in '{trimmed}'"))
                })?;
                if name.is_empty() || !(1..=4094).contains(&min) || !(1..=4094).contains(&max) || min > max {
                    return Err(DbError::BadRequest(format!(
                        "Invalid VLAN range '{trimmed}': expected physnet:1..4094:min<=max"
                    )));
                }
                out.push((name.to_string(), Some((min, max))));
            }
            _ => {
                return Err(DbError::BadRequest(format!(
                    "Invalid VLAN range '{trimmed}': expected physnet or physnet:min:max"
                )));
            }
        }
    }
    Ok(out)
}

/// Validates a flat/vlan `physical_network` and optional `segmentation_id` against ML2 config.
pub fn validate_segment_request(
    network_type: &str,
    physical_network: Option<&str>,
    segmentation_id: Option<i32>,
    ml2: &Ml2AllocationConfig<'_>,
) -> Result<(), DbError> {
    if !ml2.type_drivers.is_empty()
        && !ml2
            .type_drivers
            .iter()
            .any(|t| t.eq_ignore_ascii_case(network_type))
    {
        return Err(DbError::BadRequest(format!(
            "Invalid input for provider:network_type: '{network_type}' is not enabled in type_drivers"
        )));
    }
    match network_type {
        "local" => {
            if physical_network.is_some() || segmentation_id.is_some() {
                return Err(DbError::BadRequest(
                    "Invalid input for local network: physical_network and segmentation_id must not be set".into(),
                ));
            }
        }
        "flat" => {
            let phys = physical_network.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                DbError::BadRequest(
                    "Invalid input: provider:physical_network is required for flat networks".into(),
                )
            })?;
            if segmentation_id.is_some() {
                return Err(DbError::BadRequest(
                    "Invalid input: provider:segmentation_id is not allowed for flat networks".into(),
                ));
            }
            let allowed = ml2.flat_networks.iter().any(|f| f == "*" || f == phys);
            if !allowed {
                return Err(DbError::BadRequest(format!(
                    "Invalid input for operation: physical_network '{phys}' unknown for flat provider network."
                )));
            }
        }
        "vlan" => {
            let phys = physical_network.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                DbError::BadRequest(
                    "Invalid input: provider:physical_network is required for vlan networks".into(),
                )
            })?;
            let ranges = parse_vlan_ranges(ml2.network_vlan_ranges)?;
            let phys_ranges: Vec<_> = ranges.iter().filter(|(p, _)| p == phys).collect();
            if phys_ranges.is_empty() {
                return Err(DbError::BadRequest(format!(
                    "Invalid input for operation: physical_network '{phys}' unknown for VLAN provider network."
                )));
            }
            if let Some(vid) = segmentation_id {
                if !(1..=4094).contains(&vid) {
                    return Err(DbError::BadRequest(format!(
                        "Invalid input for provider:segmentation_id: VLAN ID {vid} must be between 1 and 4094"
                    )));
                }
            }
        }
        "vxlan" => {
            if physical_network.is_some() {
                return Err(DbError::BadRequest(
                    "Invalid input: provider:physical_network is not allowed for vxlan networks".into(),
                ));
            }
            if let Some(vni) = segmentation_id {
                if !(1..=16_777_215).contains(&vni) {
                    return Err(DbError::BadRequest(format!(
                        "Invalid input for provider:segmentation_id: VXLAN VNI {vni} out of range (1..16777215)"
                    )));
                }
            }
        }
        "geneve" => {
            if physical_network.is_some() {
                return Err(DbError::BadRequest(
                    "Invalid input: provider:physical_network is not allowed for geneve networks".into(),
                ));
            }
            if let Some(vni) = segmentation_id {
                if !(1..=16_777_215).contains(&vni) {
                    return Err(DbError::BadRequest(format!(
                        "Invalid input for provider:segmentation_id: Geneve VNI {vni} out of range (1..16777215)"
                    )));
                }
            }
        }
        "gre" => {
            if physical_network.is_some() {
                return Err(DbError::BadRequest(
                    "Invalid input: provider:physical_network is not allowed for gre networks".into(),
                ));
            }
            if let Some(gid) = segmentation_id {
                if gid < 1 {
                    return Err(DbError::BadRequest(format!(
                        "Invalid input for provider:segmentation_id: GRE tunnel ID {gid} must be >= 1"
                    )));
                }
            }
        }
        other => {
            return Err(DbError::BadRequest(format!(
                "Invalid input for provider:network_type: unknown network type '{other}'"
            )));
        }
    }
    Ok(())
}

impl NeutronStore {
    /// 1:1 port of `neutron/plugins/ml2/drivers/type_tunnel.py:_sync_allocations` and
    /// `type_vlan.py:_sync_vlan_allocations`: populates `ml2_geneve_allocations`,
    /// `ml2_vxlan_allocations`, `ml2_gre_allocations`, and `ml2_vlan_allocations`
    /// from configured ML2 ranges and prunes unallocated IDs outside configured ranges.
    pub async fn sync_ml2_allocations(
        &self,
        ml2: &Ml2AllocationConfig<'_>,
    ) -> Result<(), DbError> {
        const MAX_PRESEED_PER_DRIVER: usize = 65_536;
        const CHUNK_SIZE: usize = 500;

        for (driver_name, table, col, raw_ranges) in [
            ("geneve", "ml2_geneve_allocations", "geneve_vni", ml2.geneve_vni_ranges),
            ("vxlan", "ml2_vxlan_allocations", "vxlan_vni", ml2.vxlan_vni_ranges),
            ("gre", "ml2_gre_allocations", "gre_id", ml2.gre_tunnel_id_ranges),
        ] {
            if !ml2.type_drivers.is_empty()
                && !ml2
                    .type_drivers
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(driver_name))
            {
                continue;
            }
            let Ok(ranges) = parse_id_ranges(raw_ranges) else {
                continue;
            };
            if ranges.is_empty() {
                continue;
            }

            // Prune unallocated IDs outside configured ranges
            let mut keep_clauses = Vec::with_capacity(ranges.len());
            for (min, max) in &ranges {
                keep_clauses.push(format!("({col} BETWEEN {min} AND {max})"));
            }
            let prune_sql = format!(
                "DELETE FROM {table} WHERE allocated = 0 AND NOT ({})",
                keep_clauses.join(" OR ")
            );
            let _ = sqlx::query::<MySql>(&prune_sql).execute(&self.pool).await;

            // Collect IDs to pre-seed (up to MAX_PRESEED_PER_DRIVER; larger ranges allocate lazily)
            let mut ids_to_seed = Vec::new();
            for (min, max) in &ranges {
                for id in *min..=*max {
                    ids_to_seed.push(id);
                    if ids_to_seed.len() >= MAX_PRESEED_PER_DRIVER {
                        break;
                    }
                }
                if ids_to_seed.len() >= MAX_PRESEED_PER_DRIVER {
                    break;
                }
            }
            for chunk in ids_to_seed.chunks(CHUNK_SIZE) {
                let values: Vec<String> = chunk.iter().map(|id| format!("({id}, 0)")).collect();
                let ins_sql = format!(
                    "INSERT IGNORE INTO {table} ({col}, allocated) VALUES {}",
                    values.join(",")
                );
                sqlx::query::<MySql>(&ins_sql).execute(&self.pool).await?;
            }
        }

        if ml2.type_drivers.is_empty()
            || ml2.type_drivers.iter().any(|d| d.eq_ignore_ascii_case("vlan"))
        {
            if let Ok(vlan_ranges) = parse_vlan_ranges(ml2.network_vlan_ranges) {
                for (phys, bounds_opt) in vlan_ranges {
                    let Some((min, max)) = bounds_opt else {
                        continue;
                    };
                    let ids: Vec<i32> = (min..=max).collect();
                    for chunk in ids.chunks(CHUNK_SIZE) {
                        let placeholders: Vec<&str> = chunk.iter().map(|_| "(?, ?, 0)").collect();
                        let ins_sql = format!(
                            "INSERT IGNORE INTO ml2_vlan_allocations (physical_network, vlan_id, allocated) VALUES {}",
                            placeholders.join(",")
                        );
                        let mut q = sqlx::query::<MySql>(&ins_sql);
                        for vid in chunk {
                            q = q.bind(&phys).bind(*vid);
                        }
                        q.execute(&self.pool).await?;
                    }
                }
            }
        }

        Ok(())
    }

    pub async fn list_rbac_shared_network_ids_for_project(
        &self,
        project_id: &str,
    ) -> Result<HashSet<String>, DbError> {
        let rows = sqlx::query(
            "SELECT DISTINCT object_id FROM networkrbacs WHERE action = 'access_as_shared' AND (target_project = '*' OR target_project = ?)",
        )
        .bind(project_id)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut set = HashSet::new();
        for r in rows {
            if let Ok(id) = r.try_get::<String, _>("object_id") {
                set.insert(id);
            }
        }
        Ok(set)
    }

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
        ml2: &Ml2AllocationConfig<'_>,
    ) -> Result<NetworkRecord, DbError> {
        validate_segment_request(network_type, physical_network, segmentation_id, ml2)?;
        let seg_id = self
            .allocate_network_segment(network_type, physical_network, segmentation_id, ml2)
            .await?;

        let id = Uuid::new_v4().to_string();
        let std_id = match self.create_standard_attr("networks", description).await {
            Ok(s) => s,
            Err(e) => {
                let _ = self
                    .release_network_segment(network_type, physical_network, seg_id)
                    .await;
                return Err(e);
            }
        };
        if let Err(e) = sqlx::query::<MySql>(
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
        .map_err(map_conflict)
        {
            let _ = self
                .release_network_segment(network_type, physical_network, seg_id)
                .await;
            let _ = self.delete_standard_attr(std_id).await;
            return Err(e);
        }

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

        let seg_std = self.create_standard_attr("networksegments", "").await?;
        sqlx::query::<MySql>(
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
        .await
        .map_err(map_conflict)?;

        self.get_network(&id).await
    }

    async fn allocate_network_segment(
        &self,
        network_type: &str,
        physical_network: Option<&str>,
        requested_id: Option<i32>,
        ml2: &Ml2AllocationConfig<'_>,
    ) -> Result<Option<i32>, DbError> {
        match network_type {
            "local" | "flat" => Ok(None),
            "vlan" => {
                let phys = physical_network.ok_or_else(|| {
                    DbError::BadRequest("physical_network required for vlan".into())
                })?;
                if let Some(vid) = requested_id {
                    let res = sqlx::query::<MySql>(
                        "UPDATE ml2_vlan_allocations SET allocated = 1
                         WHERE physical_network = ? AND vlan_id = ? AND allocated = 0",
                    )
                    .bind(phys)
                    .bind(vid)
                    .execute(&self.pool)
                    .await?;
                    if res.rows_affected() == 0 {
                        // Allow explicit provider VLAN outside pre-seeded pool if not already allocated
                        let exists: Option<i8> = sqlx::query_scalar(
                            "SELECT allocated FROM ml2_vlan_allocations WHERE physical_network = ? AND vlan_id = ?",
                        )
                        .bind(phys)
                        .bind(vid)
                        .fetch_optional(&self.pool)
                        .await?;
                        if exists.is_some() {
                            return Err(DbError::Conflict(format!(
                                "Unable to create the network. The VLAN {vid} on physical network {phys} is in use."
                            )));
                        }
                        sqlx::query::<MySql>(
                            "INSERT INTO ml2_vlan_allocations (physical_network, vlan_id, allocated)
                             VALUES (?, ?, 1)",
                        )
                        .bind(phys)
                        .bind(vid)
                        .execute(&self.pool)
                        .await
                        .map_err(map_conflict)?;
                    }
                    return Ok(Some(vid));
                }
                let ranges = parse_vlan_ranges(ml2.network_vlan_ranges)?;
                for (r_phys, bounds) in ranges {
                    if r_phys != phys {
                        continue;
                    }
                    let Some((min, max)) = bounds else {
                        continue;
                    };
                    let row = sqlx::query(
                        "SELECT vlan_id FROM ml2_vlan_allocations
                         WHERE physical_network = ? AND allocated = 0 AND vlan_id BETWEEN ? AND ?
                         ORDER BY vlan_id ASC LIMIT 1",
                    )
                    .bind(phys)
                    .bind(min)
                    .bind(max)
                    .fetch_optional(&self.pool)
                    .await?;
                    if let Some(r) = row {
                        let vid: i32 = r.try_get("vlan_id")?;
                        let upd = sqlx::query::<MySql>(
                            "UPDATE ml2_vlan_allocations SET allocated = 1
                             WHERE physical_network = ? AND vlan_id = ? AND allocated = 0",
                        )
                        .bind(phys)
                        .bind(vid)
                        .execute(&self.pool)
                        .await?;
                        if upd.rows_affected() > 0 {
                            return Ok(Some(vid));
                        }
                    } else {
                        let used_rows = sqlx::query(
                            "SELECT vlan_id FROM ml2_vlan_allocations
                             WHERE physical_network = ? AND allocated = 1 AND vlan_id BETWEEN ? AND ?",
                        )
                        .bind(phys)
                        .bind(min)
                        .bind(max)
                        .fetch_all(&self.pool)
                        .await?;
                        let used: HashSet<i32> = used_rows
                            .into_iter()
                            .filter_map(|r| r.try_get::<i32, _>("vlan_id").ok())
                            .collect();
                        for cand in min..=max {
                            if !used.contains(&cand)
                                && sqlx::query::<MySql>(
                                    "INSERT INTO ml2_vlan_allocations (physical_network, vlan_id, allocated) VALUES (?, ?, 1)",
                                )
                                .bind(phys)
                                .bind(cand)
                                .execute(&self.pool)
                                .await
                                .is_ok()
                            {
                                return Ok(Some(cand));
                            }
                        }
                    }
                }
                Err(DbError::NoNetworkAvailable(format!(
                    "Unable to create the network. No tenant VLAN available on physical network '{phys}'."
                )))
            }
            "vxlan" => {
                self.allocate_tunnel_id(
                    "ml2_vxlan_allocations",
                    "vxlan_vni",
                    "vxlan",
                    requested_id,
                    ml2.vxlan_vni_ranges,
                )
                .await
            }
            "gre" => {
                self.allocate_tunnel_id(
                    "ml2_gre_allocations",
                    "gre_id",
                    "gre",
                    requested_id,
                    ml2.gre_tunnel_id_ranges,
                )
                .await
            }
            "geneve" => {
                self.allocate_tunnel_id(
                    "ml2_geneve_allocations",
                    "geneve_vni",
                    "geneve",
                    requested_id,
                    ml2.geneve_vni_ranges,
                )
                .await
            }
            other => Err(DbError::BadRequest(format!(
                "Unsupported network_type '{other}'"
            ))),
        }
    }

    async fn allocate_tunnel_id(
        &self,
        table: &str,
        column: &str,
        net_type: &str,
        requested_id: Option<i32>,
        raw_ranges: &[String],
    ) -> Result<Option<i32>, DbError> {
        if let Some(tid) = requested_id {
            let upd_sql = format!("UPDATE {table} SET allocated = 1 WHERE {column} = ? AND allocated = 0");
            let res = sqlx::query::<MySql>(&upd_sql)
                .bind(tid)
                .execute(&self.pool)
                .await?;
            if res.rows_affected() == 0 {
                let check_sql = format!("SELECT allocated FROM {table} WHERE {column} = ?");
                let exists: Option<i8> = sqlx::query_scalar(&check_sql)
                    .bind(tid)
                    .fetch_optional(&self.pool)
                    .await?;
                if exists.is_some() {
                    return Err(DbError::Conflict(format!(
                        "Unable to create the network. The tunnel ID {tid} is in use for {net_type}."
                    )));
                }
                let ins_sql = format!("INSERT INTO {table} ({column}, allocated) VALUES (?, 1)");
                sqlx::query::<MySql>(&ins_sql)
                    .bind(tid)
                    .execute(&self.pool)
                    .await
                    .map_err(map_conflict)?;
            }
            return Ok(Some(tid));
        }

        let ranges = parse_id_ranges(raw_ranges)?;
        if ranges.is_empty() {
            let sel_sql = format!(
                "SELECT {column} FROM {table} WHERE allocated = 0 ORDER BY {column} ASC LIMIT 1"
            );
            if let Some(r) = sqlx::query(&sel_sql).fetch_optional(&self.pool).await? {
                let tid: i32 = r.try_get(column)?;
                let upd_sql =
                    format!("UPDATE {table} SET allocated = 1 WHERE {column} = ? AND allocated = 0");
                let upd = sqlx::query::<MySql>(&upd_sql)
                    .bind(tid)
                    .execute(&self.pool)
                    .await?;
                if upd.rows_affected() > 0 {
                    return Ok(Some(tid));
                }
            }
        } else {
            for (min, max) in ranges {
                let sel_sql = format!(
                    "SELECT {column} FROM {table} WHERE allocated = 0 AND {column} BETWEEN ? AND ? ORDER BY {column} ASC LIMIT 1"
                );
                if let Some(r) = sqlx::query(&sel_sql)
                    .bind(min)
                    .bind(max)
                    .fetch_optional(&self.pool)
                    .await?
                {
                    let tid: i32 = r.try_get(column)?;
                    let upd_sql = format!(
                        "UPDATE {table} SET allocated = 1 WHERE {column} = ? AND allocated = 0"
                    );
                    let upd = sqlx::query::<MySql>(&upd_sql)
                        .bind(tid)
                        .execute(&self.pool)
                        .await?;
                    if upd.rows_affected() > 0 {
                        return Ok(Some(tid));
                    }
                } else {
                    let used_sql = format!(
                        "SELECT {column} FROM {table} WHERE allocated = 1 AND {column} BETWEEN ? AND ?"
                    );
                    let used_rows = sqlx::query(&used_sql)
                        .bind(min)
                        .bind(max)
                        .fetch_all(&self.pool)
                        .await?;
                    let used: HashSet<i32> = used_rows
                        .into_iter()
                        .filter_map(|r| r.try_get::<i32, _>(column).ok())
                        .collect();
                    let ins_sql =
                        format!("INSERT INTO {table} ({column}, allocated) VALUES (?, 1)");
                    for cand in min..=max {
                        if !used.contains(&cand)
                            && sqlx::query::<MySql>(&ins_sql)
                                .bind(cand)
                                .execute(&self.pool)
                                .await
                                .is_ok()
                        {
                            return Ok(Some(cand));
                        }
                    }
                }
            }
        }

        Err(DbError::NoNetworkAvailable(format!(
            "Unable to create the network. No tenant {net_type} network is available for allocation."
        )))
    }

    async fn release_network_segment(
        &self,
        network_type: &str,
        physical_network: Option<&str>,
        segmentation_id: Option<i32>,
    ) -> Result<(), DbError> {
        let Some(seg_id) = segmentation_id else {
            return Ok(());
        };
        match network_type {
            "vlan" => {
                if let Some(phys) = physical_network {
                    sqlx::query::<MySql>(
                        "UPDATE ml2_vlan_allocations SET allocated = 0 WHERE physical_network = ? AND vlan_id = ?",
                    )
                    .bind(phys)
                    .bind(seg_id)
                    .execute(&self.pool)
                    .await?;
                }
            }
            "vxlan" => {
                sqlx::query::<MySql>("UPDATE ml2_vxlan_allocations SET allocated = 0 WHERE vxlan_vni = ?")
                    .bind(seg_id)
                    .execute(&self.pool)
                    .await?;
            }
            "gre" => {
                sqlx::query::<MySql>("UPDATE ml2_gre_allocations SET allocated = 0 WHERE gre_id = ?")
                    .bind(seg_id)
                    .execute(&self.pool)
                    .await?;
            }
            "geneve" => {
                sqlx::query::<MySql>("UPDATE ml2_geneve_allocations SET allocated = 0 WHERE geneve_vni = ?")
                    .bind(seg_id)
                    .execute(&self.pool)
                    .await?;
            }
            _ => {}
        }
        Ok(())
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
        // Properly cascade-delete remaining DHCP/distributed ports and subnets
        // BEFORE releasing ML2 segments so a failed delete never leaks segments back into the pool.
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
        // Release allocated segments across all ML2 type drivers (vlan/vxlan/gre/geneve)
        for seg in &cur.segments {
            self.release_network_segment(
                &seg.network_type,
                seg.physical_network.as_deref(),
                seg.segmentation_id,
            )
            .await?;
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
