use crate::{
    error::{DbError, map_conflict},
    ipam::default_subnet_pool,
    models::{AddressScopeRecord, AllocationPool, HostRoute, SubnetPoolRecord, SubnetRecord},
    store::NeutronStore,
};
use sqlx::{MySql, Row};
use std::collections::HashMap;
use uuid::Uuid;

impl NeutronStore {
    pub async fn list_subnets(&self) -> Result<Vec<SubnetRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT s.id, s.project_id, s.name, s.network_id, s.ip_version, s.cidr,
                    s.gateway_ip, s.enable_dhcp, s.ipv6_ra_mode, s.ipv6_address_mode,
                    s.subnetpool_id, s.standard_attr_id, s.segment_id,
                    sa.revision_number, sa.description, sa.created_at, sa.updated_at,
                    sdp.dns_publish_fixed_ip
             FROM subnets s
             JOIN standardattributes sa ON sa.id = s.standard_attr_id
             LEFT JOIN subnet_dns_publish_fixed_ips sdp ON sdp.subnet_id = s.id
             ORDER BY sa.created_at DESC, s.id",
        )
        .fetch_all(&self.pool)
        .await?;

        let pool_rows = sqlx::query("SELECT subnet_id, first_ip, last_ip FROM ipallocationpools")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut pools_by_sub: HashMap<String, Vec<AllocationPool>> = HashMap::new();
        for r in pool_rows {
            let sid: String = r.try_get("subnet_id")?;
            pools_by_sub.entry(sid).or_default().push(AllocationPool {
                start: r.try_get("first_ip")?,
                end: r.try_get("last_ip")?,
            });
        }

        let dns_rows = sqlx::query("SELECT subnet_id, address FROM dnsnameservers ORDER BY `order` ASC")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut dns_by_sub: HashMap<String, Vec<String>> = HashMap::new();
        for r in dns_rows {
            let sid: String = r.try_get("subnet_id")?;
            dns_by_sub.entry(sid).or_default().push(r.try_get("address")?);
        }

        let route_rows = sqlx::query("SELECT subnet_id, destination, nexthop FROM subnetroutes")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut routes_by_sub: HashMap<String, Vec<HostRoute>> = HashMap::new();
        for r in route_rows {
            let sid: String = r.try_get("subnet_id")?;
            routes_by_sub.entry(sid).or_default().push(HostRoute {
                destination: r.try_get("destination")?,
                nexthop: r.try_get("nexthop")?,
            });
        }

        let st_rows = sqlx::query("SELECT subnet_id, service_type FROM subnet_service_types")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut st_by_sub: HashMap<String, Vec<String>> = HashMap::new();
        for r in st_rows {
            let sid: String = r.try_get("subnet_id")?;
            st_by_sub.entry(sid).or_default().push(r.try_get("service_type")?);
        }

        let tags_map = self.load_tags_map().await.unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            let std_id: i64 = r.try_get("standard_attr_id")?;
            out.push(SubnetRecord {
                id: id.clone(),
                project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                name: r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                network_id: r.try_get("network_id")?,
                ip_version: r.try_get("ip_version")?,
                cidr: r.try_get("cidr")?,
                gateway_ip: r.try_get("gateway_ip")?,
                enable_dhcp: r.try_get::<Option<i8>, _>("enable_dhcp")?.unwrap_or(1) != 0,
                ipv6_ra_mode: r.try_get("ipv6_ra_mode")?,
                ipv6_address_mode: r.try_get("ipv6_address_mode")?,
                subnetpool_id: r.try_get("subnetpool_id")?,
                segment_id: r.try_get("segment_id")?,
                allocation_pools: pools_by_sub.remove(&id).unwrap_or_default(),
                dns_nameservers: dns_by_sub.remove(&id).unwrap_or_default(),
                host_routes: routes_by_sub.remove(&id).unwrap_or_default(),
                service_types: st_by_sub.remove(&id).unwrap_or_default(),
                dns_publish_fixed_ip: r.try_get::<Option<i8>, _>("dns_publish_fixed_ip")?.unwrap_or(0) != 0,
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

    pub async fn get_subnet(&self, id: &str) -> Result<SubnetRecord, DbError> {
        self.list_subnets()
            .await?
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| DbError::NotFound(format!("Subnet {id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_subnet(
        &self,
        project_id: &str,
        network_id: &str,
        name: &str,
        description: &str,
        ip_version: i32,
        cidr: &str,
        gateway_ip: Option<&str>,
        enable_dhcp: bool,
        allocation_pools: Option<Vec<AllocationPool>>,
        dns_nameservers: &[String],
        host_routes: &[HostRoute],
        subnetpool_id: Option<&str>,
    ) -> Result<SubnetRecord, DbError> {
        let _ = self.get_network(network_id).await?;
        let (computed_gw, def_start, def_end) = default_subnet_pool(cidr, gateway_ip)?;
        let pools = allocation_pools.filter(|p| !p.is_empty()).unwrap_or_else(|| {
            vec![AllocationPool {
                start: def_start,
                end: def_end,
            }]
        });

        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("subnets", description).await?;
        sqlx::query::<MySql>(
            "INSERT INTO subnets
             (project_id, id, name, network_id, ip_version, cidr, gateway_ip, enable_dhcp, subnetpool_id, standard_attr_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(network_id)
        .bind(ip_version)
        .bind(cidr)
        .bind(computed_gw.as_deref())
        .bind(if enable_dhcp { 1i8 } else { 0i8 })
        .bind(subnetpool_id)
        .bind(std_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;

        for pool in &pools {
            sqlx::query::<MySql>(
                "INSERT INTO ipallocationpools (id, subnet_id, first_ip, last_ip) VALUES (?, ?, ?, ?)",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(&id)
            .bind(&pool.start)
            .bind(&pool.end)
            .execute(&self.pool)
            .await?;
        }
        for (idx, dns) in dns_nameservers.iter().enumerate() {
            sqlx::query::<MySql>(
                "INSERT INTO dnsnameservers (address, subnet_id, `order`) VALUES (?, ?, ?)",
            )
            .bind(dns)
            .bind(&id)
            .bind(idx as i32)
            .execute(&self.pool)
            .await?;
        }
        for r in host_routes {
            sqlx::query::<MySql>(
                "INSERT INTO subnetroutes (destination, nexthop, subnet_id) VALUES (?, ?, ?)",
            )
            .bind(&r.destination)
            .bind(&r.nexthop)
            .bind(&id)
            .execute(&self.pool)
            .await?;
        }
        self.get_subnet(&id).await
    }

    pub async fn update_subnet(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        gateway_ip: Option<Option<&str>>,
        enable_dhcp: Option<bool>,
        dns_nameservers: Option<&[String]>,
        host_routes: Option<&[HostRoute]>,
    ) -> Result<SubnetRecord, DbError> {
        let cur = self.get_subnet(id).await?;
        let new_gw = match gateway_ip {
            Some(g) => g.map(String::from),
            None => cur.gateway_ip.clone(),
        };
        sqlx::query::<MySql>(
            "UPDATE subnets SET name = ?, gateway_ip = ?, enable_dhcp = ? WHERE id = ?",
        )
        .bind(name.unwrap_or(&cur.name))
        .bind(new_gw.as_deref())
        .bind(if enable_dhcp.unwrap_or(cur.enable_dhcp) { 1i8 } else { 0i8 })
        .bind(id)
        .execute(&self.pool)
        .await?;

        if let Some(dns_list) = dns_nameservers {
            sqlx::query::<MySql>("DELETE FROM dnsnameservers WHERE subnet_id = ?")
                .bind(id)
                .execute(&self.pool)
                .await?;
            for (idx, dns) in dns_list.iter().enumerate() {
                sqlx::query::<MySql>(
                    "INSERT INTO dnsnameservers (address, subnet_id, `order`) VALUES (?, ?, ?)",
                )
                .bind(dns)
                .bind(id)
                .bind(idx as i32)
                .execute(&self.pool)
                .await?;
            }
        }
        if let Some(routes) = host_routes {
            sqlx::query::<MySql>("DELETE FROM subnetroutes WHERE subnet_id = ?")
                .bind(id)
                .execute(&self.pool)
                .await?;
            for r in routes {
                sqlx::query::<MySql>(
                    "INSERT INTO subnetroutes (destination, nexthop, subnet_id) VALUES (?, ?, ?)",
                )
                .bind(&r.destination)
                .bind(&r.nexthop)
                .bind(id)
                .execute(&self.pool)
                .await?;
            }
        }
        self.bump_standard_attr(cur.standard_attr_id, description).await?;
        self.get_subnet(id).await
    }

    pub async fn delete_subnet(&self, id: &str) -> Result<(), DbError> {
        let cur = self.get_subnet(id).await?;
        let used: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ipallocations ia
             JOIN ports p ON p.id = ia.port_id
             WHERE ia.subnet_id = ? AND p.device_owner NOT IN ('network:dhcp', 'network:distributed')",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        if used > 0 {
            return Err(DbError::Conflict(format!(
                "Unable to complete operation on subnet {id}: One or more ports have an IP allocation from this subnet."
            )));
        }
        sqlx::query::<MySql>("DELETE FROM subnet_service_types WHERE subnet_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM subnet_dns_publish_fixed_ips WHERE subnet_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM ipallocations WHERE subnet_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM ipallocationpools WHERE subnet_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM dnsnameservers WHERE subnet_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM subnetroutes WHERE subnet_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM subnets WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        self.delete_standard_attr(cur.standard_attr_id).await?;
        Ok(())
    }

    // --- Subnet Pools ---

    pub async fn list_subnetpools(&self) -> Result<Vec<SubnetPoolRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT sp.id, sp.project_id, sp.name, sp.ip_version, sp.default_prefixlen,
                    sp.min_prefixlen, sp.max_prefixlen, sp.shared, sp.default_quota,
                    sp.address_scope_id, sp.is_default, sp.standard_attr_id,
                    sa.revision_number, sa.description, sa.created_at, sa.updated_at
             FROM subnetpools sp
             JOIN standardattributes sa ON sa.id = sp.standard_attr_id
             ORDER BY sa.created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        let p_rows = sqlx::query("SELECT subnetpool_id, cidr FROM subnetpoolprefixes")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut pref_map: HashMap<String, Vec<String>> = HashMap::new();
        for r in p_rows {
            let sid: String = r.try_get("subnetpool_id")?;
            pref_map.entry(sid).or_default().push(r.try_get("cidr")?);
        }
        let tags_map = self.load_tags_map().await.unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            let std_id: i64 = r.try_get("standard_attr_id")?;
            out.push(SubnetPoolRecord {
                id: id.clone(),
                project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                name: r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                ip_version: r.try_get("ip_version")?,
                default_prefixlen: r.try_get("default_prefixlen")?,
                min_prefixlen: r.try_get("min_prefixlen")?,
                max_prefixlen: r.try_get("max_prefixlen")?,
                shared: r.try_get::<Option<i8>, _>("shared")?.unwrap_or(0) != 0,
                default_quota: r.try_get("default_quota")?,
                address_scope_id: r.try_get("address_scope_id")?,
                is_default: r.try_get::<Option<i8>, _>("is_default")?.unwrap_or(0) != 0,
                prefixes: pref_map.remove(&id).unwrap_or_default(),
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

    pub async fn create_subnetpool(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        prefixes: &[String],
        ip_version: i32,
        default_prefixlen: i32,
        min_prefixlen: i32,
        max_prefixlen: i32,
        shared: bool,
        address_scope_id: Option<&str>,
    ) -> Result<SubnetPoolRecord, DbError> {
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("subnetpools", description).await?;
        let hash = Uuid::new_v4().simple().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO subnetpools
             (project_id, id, name, ip_version, default_prefixlen, min_prefixlen, max_prefixlen, shared, hash, address_scope_id, is_default, standard_attr_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(ip_version)
        .bind(default_prefixlen)
        .bind(min_prefixlen)
        .bind(max_prefixlen)
        .bind(if shared { 1i8 } else { 0i8 })
        .bind(&hash)
        .bind(address_scope_id)
        .bind(std_id)
        .execute(&self.pool)
        .await?;
        for p in prefixes {
            sqlx::query::<MySql>("INSERT INTO subnetpoolprefixes (cidr, subnetpool_id) VALUES (?, ?)")
                .bind(p)
                .bind(&id)
                .execute(&self.pool)
                .await?;
        }
        self.list_subnetpools()
            .await?
            .into_iter()
            .find(|x| x.id == id)
            .ok_or_else(|| DbError::NotFound(format!("SubnetPool {id}")))
    }

    pub async fn get_subnetpool(&self, id: &str) -> Result<SubnetPoolRecord, DbError> {
        self.list_subnetpools()
            .await?
            .into_iter()
            .find(|x| x.id == id)
            .ok_or_else(|| DbError::NotFound(format!("SubnetPool {id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_subnetpool(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        prefixes: Option<&[String]>,
        default_prefixlen: Option<i32>,
        min_prefixlen: Option<i32>,
        max_prefixlen: Option<i32>,
        address_scope_id: Option<Option<&str>>,
        is_default: Option<bool>,
    ) -> Result<SubnetPoolRecord, DbError> {
        let cur = self.get_subnetpool(id).await?;
        let new_scope = match address_scope_id {
            Some(s) => s.map(String::from),
            None => cur.address_scope_id.clone(),
        };
        sqlx::query::<MySql>(
            "UPDATE subnetpools SET name = ?, default_prefixlen = ?, min_prefixlen = ?, max_prefixlen = ?, address_scope_id = ?, is_default = ? WHERE id = ?",
        )
        .bind(name.unwrap_or(&cur.name))
        .bind(default_prefixlen.unwrap_or(cur.default_prefixlen))
        .bind(min_prefixlen.unwrap_or(cur.min_prefixlen))
        .bind(max_prefixlen.unwrap_or(cur.max_prefixlen))
        .bind(new_scope.as_deref())
        .bind(if is_default.unwrap_or(cur.is_default) { 1i8 } else { 0i8 })
        .bind(id)
        .execute(&self.pool)
        .await?;
        if let Some(prefs) = prefixes {
            sqlx::query::<MySql>("DELETE FROM subnetpoolprefixes WHERE subnetpool_id = ?")
                .bind(id)
                .execute(&self.pool)
                .await?;
            for p in prefs {
                sqlx::query::<MySql>("INSERT INTO subnetpoolprefixes (cidr, subnetpool_id) VALUES (?, ?)")
                    .bind(p)
                    .bind(id)
                    .execute(&self.pool)
                    .await?;
            }
        }
        self.bump_standard_attr(cur.standard_attr_id, description).await?;
        self.get_subnetpool(id).await
    }

    pub async fn delete_subnetpool(&self, id: &str) -> Result<(), DbError> {
        let sp = self
            .list_subnetpools()
            .await?
            .into_iter()
            .find(|x| x.id == id)
            .ok_or_else(|| DbError::NotFound(format!("SubnetPool {id}")))?;
        let in_use: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM subnets WHERE subnetpool_id = ?")
                .bind(id)
                .fetch_one(&self.pool)
                .await?;
        if in_use > 0 {
            return Err(DbError::Conflict(format!(
                "Subnet pool {id} cannot be deleted because one or more subnets are still allocated from it"
            )));
        }
        sqlx::query::<MySql>("DELETE FROM subnetpoolrbacs WHERE object_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM subnetpoolprefixes WHERE subnetpool_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM subnetpools WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        self.delete_standard_attr(sp.standard_attr_id).await?;
        Ok(())
    }

    pub async fn add_subnetpool_prefixes(
        &self,
        id: &str,
        prefixes: &[String],
    ) -> Result<SubnetPoolRecord, DbError> {
        let cur = self.get_subnetpool(id).await?;
        for p in prefixes {
            if !cur.prefixes.iter().any(|existing| existing == p) {
                sqlx::query::<MySql>(
                    "INSERT IGNORE INTO subnetpoolprefixes (cidr, subnetpool_id) VALUES (?, ?)",
                )
                .bind(p)
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(map_conflict)?;
            }
        }
        self.bump_standard_attr(cur.standard_attr_id, None).await?;
        self.get_subnetpool(id).await
    }

    pub async fn remove_subnetpool_prefixes(
        &self,
        id: &str,
        prefixes: &[String],
    ) -> Result<SubnetPoolRecord, DbError> {
        let cur = self.get_subnetpool(id).await?;
        for p in prefixes {
            sqlx::query::<MySql>(
                "DELETE FROM subnetpoolprefixes WHERE subnetpool_id = ? AND cidr = ?",
            )
            .bind(id)
            .bind(p)
            .execute(&self.pool)
            .await?;
        }
        self.bump_standard_attr(cur.standard_attr_id, None).await?;
        self.get_subnetpool(id).await
    }

    pub async fn onboard_network_subnets(
        &self,
        subnetpool_id: &str,
        network_id: &str,
    ) -> Result<Vec<(String, String)>, DbError> {
        let sp = self.get_subnetpool(subnetpool_id).await?;
        let _ = self.get_network(network_id).await?;
        let subnets = self.list_subnets().await?;
        let mut onboarded = Vec::new();
        for s in subnets
            .into_iter()
            .filter(|s| s.network_id == network_id && s.ip_version == sp.ip_version && s.subnetpool_id.is_none())
        {
            sqlx::query::<MySql>(
                "INSERT IGNORE INTO subnetpoolprefixes (cidr, subnetpool_id) VALUES (?, ?)",
            )
            .bind(&s.cidr)
            .bind(subnetpool_id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
            sqlx::query::<MySql>("UPDATE subnets SET subnetpool_id = ? WHERE id = ?")
                .bind(subnetpool_id)
                .bind(&s.id)
                .execute(&self.pool)
                .await?;
            self.bump_standard_attr(s.standard_attr_id, None).await?;
            onboarded.push((s.id, s.cidr));
        }
        self.bump_standard_attr(sp.standard_attr_id, None).await?;
        Ok(onboarded)
    }

    // --- Address Scopes ---

    pub async fn list_address_scopes(&self) -> Result<Vec<AddressScopeRecord>, DbError> {
        let rows = sqlx::query("SELECT id, name, project_id, shared, ip_version FROM address_scopes ORDER BY name")
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(AddressScopeRecord {
                id: r.try_get("id")?,
                name: r.try_get("name")?,
                project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                shared: r.try_get::<Option<i8>, _>("shared")?.unwrap_or(0) != 0,
                ip_version: r.try_get("ip_version")?,
            });
        }
        Ok(out)
    }

    pub async fn create_address_scope(
        &self,
        project_id: &str,
        name: &str,
        ip_version: i32,
        shared: bool,
    ) -> Result<AddressScopeRecord, DbError> {
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO address_scopes (id, name, project_id, shared, ip_version) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(name)
        .bind(project_id)
        .bind(if shared { 1i8 } else { 0i8 })
        .bind(ip_version)
        .execute(&self.pool)
        .await?;
        Ok(AddressScopeRecord {
            id,
            project_id: project_id.to_string(),
            name: name.to_string(),
            shared,
            ip_version,
        })
    }

    pub async fn get_address_scope(&self, id: &str) -> Result<AddressScopeRecord, DbError> {
        self.list_address_scopes()
            .await?
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| DbError::NotFound(format!("AddressScope {id}")))
    }

    pub async fn update_address_scope(
        &self,
        id: &str,
        name: Option<&str>,
        shared: Option<bool>,
    ) -> Result<AddressScopeRecord, DbError> {
        let cur = self.get_address_scope(id).await?;
        sqlx::query::<MySql>("UPDATE address_scopes SET name = ?, shared = ? WHERE id = ?")
            .bind(name.unwrap_or(&cur.name))
            .bind(if shared.unwrap_or(cur.shared) { 1i8 } else { 0i8 })
            .bind(id)
            .execute(&self.pool)
            .await?;
        self.get_address_scope(id).await
    }

    pub async fn delete_address_scope(&self, id: &str) -> Result<(), DbError> {
        let _ = self.get_address_scope(id).await?;
        let in_use: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM subnetpools WHERE address_scope_id = ?")
                .bind(id)
                .fetch_one(&self.pool)
                .await?;
        if in_use > 0 {
            return Err(DbError::Conflict(format!(
                "Address scope {id} cannot be deleted because one or more subnet pools are using it"
            )));
        }
        sqlx::query::<MySql>("DELETE FROM addressscoperbacs WHERE object_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        let res = sqlx::query::<MySql>("DELETE FROM address_scopes WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("AddressScope {id}")));
        }
        Ok(())
    }
}
