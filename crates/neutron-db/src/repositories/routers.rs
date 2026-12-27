use crate::{
    error::{DbError, map_conflict},
    models::{FloatingIpRecord, HostRoute, RouterRecord},
    store::NeutronStore,
};
use serde_json::{Value, json};
use sqlx::{MySql, Row};
use std::collections::HashMap;
use uuid::Uuid;

impl NeutronStore {
    pub async fn list_routers(&self) -> Result<Vec<RouterRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT r.id, r.project_id, r.name, r.status, r.admin_state_up, r.gw_port_id,
                    r.enable_snat, r.standard_attr_id, r.flavor_id,
                    sa.revision_number, sa.description, sa.created_at, sa.updated_at,
                    rea.distributed, rea.ha, rea.availability_zone_hints,
                    rea.enable_default_route_ecmp, rea.enable_default_route_bfd,
                    p.network_id AS gw_network_id,
                    qrg.policy_id AS gw_qos_policy_id
             FROM routers r
             JOIN standardattributes sa ON sa.id = r.standard_attr_id
             LEFT JOIN router_extra_attributes rea ON rea.router_id = r.id
             LEFT JOIN ports p ON p.id = r.gw_port_id
             LEFT JOIN qos_router_gw_policy_bindings qrg ON qrg.router_id = r.id
             ORDER BY sa.created_at DESC, r.id",
        )
        .fetch_all(&self.pool)
        .await?;

        let route_rows = sqlx::query("SELECT router_id, destination, nexthop FROM routerroutes")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut routes_by_r: HashMap<String, Vec<HostRoute>> = HashMap::new();
        for r in route_rows {
            let rid: String = r.try_get("router_id")?;
            routes_by_r.entry(rid).or_default().push(HostRoute {
                destination: r.try_get("destination")?,
                nexthop: r.try_get("nexthop")?,
            });
        }

        let ip_rows = sqlx::query("SELECT port_id, subnet_id, ip_address FROM ipallocations")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut ips_by_port: HashMap<String, Vec<Value>> = HashMap::new();
        for r in ip_rows {
            if let Ok(Some(pid)) = r.try_get::<Option<String>, _>("port_id") {
                ips_by_port.entry(pid).or_default().push(json!({
                    "subnet_id": r.try_get::<String, _>("subnet_id")?,
                    "ip_address": r.try_get::<String, _>("ip_address")?
                }));
            }
        }

        let tags_map = self.load_tags_map().await.unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            let std_id: i64 = r.try_get("standard_attr_id")?;
            let gw_port_id: Option<String> = r.try_get("gw_port_id")?;
            let gw_net_id: Option<String> = r.try_get("gw_network_id")?;
            let gw_qos_policy_id: Option<String> = r.try_get("gw_qos_policy_id")?;
            let enable_snat = r.try_get::<Option<i8>, _>("enable_snat")?.unwrap_or(1) != 0;
            let external_gateway_info = match (&gw_port_id, &gw_net_id) {
                (Some(gpid), Some(gnid)) => {
                    let mut gw_obj = json!({
                        "network_id": gnid,
                        "enable_snat": enable_snat,
                        "external_fixed_ips": ips_by_port.get(gpid).cloned().unwrap_or_default()
                    });
                    if let Some(ref qid) = gw_qos_policy_id {
                        gw_obj["qos_policy_id"] = json!(qid);
                    }
                    Some(gw_obj)
                }
                _ => None,
            };
            let az_raw: Option<String> = r.try_get("availability_zone_hints")?;
            let az_hints: Vec<String> = az_raw
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            out.push(RouterRecord {
                id: id.clone(),
                project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                name: r.try_get::<Option<String>, _>("name")?.unwrap_or_default(),
                status: r.try_get::<Option<String>, _>("status")?.unwrap_or_else(|| "ACTIVE".into()),
                admin_state_up: r.try_get::<Option<i8>, _>("admin_state_up")?.unwrap_or(1) != 0,
                gw_port_id,
                external_gateway_info,
                routes: routes_by_r.remove(&id).unwrap_or_default(),
                distributed: r.try_get::<Option<i8>, _>("distributed")?.unwrap_or(0) != 0,
                ha: r.try_get::<Option<i8>, _>("ha")?.unwrap_or(0) != 0,
                flavor_id: r.try_get("flavor_id")?,
                availability_zone_hints: az_hints,
                enable_default_route_ecmp: r.try_get::<Option<i8>, _>("enable_default_route_ecmp")?.unwrap_or(0) != 0,
                enable_default_route_bfd: r.try_get::<Option<i8>, _>("enable_default_route_bfd")?.unwrap_or(0) != 0,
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

    pub async fn get_router(&self, id: &str) -> Result<RouterRecord, DbError> {
        self.list_routers()
            .await?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| DbError::NotFound(format!("Router {id}")))
    }

    pub async fn create_router(
        &self,
        project_id: &str,
        name: &str,
        description: &str,
        admin_state_up: bool,
        external_gateway_info: Option<&Value>,
        flavor_id: Option<&str>,
    ) -> Result<RouterRecord, DbError> {
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("routers", description).await?;
        let mut gw_port_id: Option<String> = None;
        let mut enable_snat = true;

        if let Some(gw) = external_gateway_info.filter(|v| v.is_object()) {
            if let Some(ext_net_id) = gw["network_id"].as_str() {
                enable_snat = gw["enable_snat"].as_bool().unwrap_or(true);
                let fixed_req = gw.get("external_fixed_ips").and_then(|v| v.as_array()).map(|a| a.as_slice());
                let gw_port = self
                    .create_port(
                        project_id,
                        ext_net_id,
                        "",
                        "",
                        None,
                        true,
                        &id,
                        "network:router_gateway",
                        fixed_req,
                        Some(&[]),
                        Some(false),
                        None,
                        None,
                        None,
                        &[],
                    )
                    .await?;
                gw_port_id = Some(gw_port.id);
            }
        }

        sqlx::query::<MySql>(
            "INSERT INTO routers
             (project_id, id, name, status, admin_state_up, gw_port_id, enable_snat, standard_attr_id, flavor_id)
             VALUES (?, ?, ?, 'ACTIVE', ?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(name)
        .bind(if admin_state_up { 1i8 } else { 0i8 })
        .bind(gw_port_id.as_deref())
        .bind(if enable_snat { 1i8 } else { 0i8 })
        .bind(std_id)
        .bind(flavor_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;

        let _ = sqlx::query::<MySql>(
            "INSERT INTO router_extra_attributes
             (router_id, distributed, service_router, ha, availability_zone_hints, enable_default_route_ecmp, enable_default_route_bfd)
             VALUES (?, 0, 0, 0, '[]', 0, 0)",
        )
        .bind(&id)
        .execute(&self.pool)
        .await;

        if let Some(gpid) = &gw_port_id {
            let _ = sqlx::query::<MySql>(
                "INSERT IGNORE INTO routerports (router_id, port_id, port_type) VALUES (?, ?, 'network:router_gateway')",
            )
            .bind(&id)
            .bind(gpid)
            .execute(&self.pool)
            .await;
            if let Some(qid) = external_gateway_info
                .and_then(|gw| gw.get("qos_policy_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                self.set_router_gw_qos_policy(&id, Some(qid)).await?;
            }
        }

        self.get_router(&id).await
    }

    pub async fn update_router(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        admin_state_up: Option<bool>,
        routes: Option<&[HostRoute]>,
        external_gateway_info: Option<Option<&Value>>,
    ) -> Result<RouterRecord, DbError> {
        let cur = self.get_router(id).await?;
        let mut new_gw_port_id = cur.gw_port_id.clone();
        let cur_enable_snat: Option<i8> =
            sqlx::query_scalar("SELECT enable_snat FROM routers WHERE id = ?")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;
        let mut enable_snat = cur_enable_snat.unwrap_or(1) != 0;

        if let Some(gw_opt) = external_gateway_info {
            if let Some(old_gpid) = cur.gw_port_id.as_deref() {
                sqlx::query::<MySql>("DELETE FROM routerports WHERE router_id = ? AND port_id = ?")
                    .bind(id)
                    .bind(old_gpid)
                    .execute(&self.pool)
                    .await?;
                sqlx::query::<MySql>("UPDATE routers SET gw_port_id = NULL WHERE id = ?")
                    .bind(id)
                    .execute(&self.pool)
                    .await?;
                self.delete_port_internal(old_gpid, true).await?;
                new_gw_port_id = None;
            }
            if let Some(gw) = gw_opt {
                if let Some(ext_net_id) = gw["network_id"].as_str() {
                    enable_snat = gw["enable_snat"].as_bool().unwrap_or(true);
                    let fixed_req = gw.get("external_fixed_ips").and_then(|v| v.as_array()).map(|a| a.as_slice());
                    let gw_port = self
                        .create_port(
                            &cur.project_id,
                            ext_net_id,
                            "",
                            "",
                            None,
                            true,
                            id,
                            "network:router_gateway",
                            fixed_req,
                            Some(&[]),
                            Some(false),
                            None,
                            None,
                            None,
                            &[],
                        )
                        .await?;
                    let _ = sqlx::query::<MySql>(
                        "INSERT IGNORE INTO routerports (router_id, port_id, port_type) VALUES (?, ?, 'network:router_gateway')",
                    )
                    .bind(id)
                    .bind(&gw_port.id)
                    .execute(&self.pool)
                    .await;
                    new_gw_port_id = Some(gw_port.id);
                    let qos_opt = gw
                        .get("qos_policy_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    self.set_router_gw_qos_policy(id, qos_opt).await?;
                }
            } else {
                self.set_router_gw_qos_policy(id, None).await?;
            }
        }

        sqlx::query::<MySql>(
            "UPDATE routers SET name = ?, admin_state_up = ?, gw_port_id = ?, enable_snat = ? WHERE id = ?",
        )
        .bind(name.unwrap_or(&cur.name))
        .bind(if admin_state_up.unwrap_or(cur.admin_state_up) { 1i8 } else { 0i8 })
        .bind(new_gw_port_id.as_deref())
        .bind(if enable_snat { 1i8 } else { 0i8 })
        .bind(id)
        .execute(&self.pool)
        .await?;

        if let Some(rlist) = routes {
            sqlx::query::<MySql>("DELETE FROM routerroutes WHERE router_id = ?")
                .bind(id)
                .execute(&self.pool)
                .await?;
            for rt in rlist {
                let _ = sqlx::query::<MySql>(
                    "INSERT IGNORE INTO routerroutes (destination, nexthop, router_id) VALUES (?, ?, ?)",
                )
                .bind(&rt.destination)
                .bind(&rt.nexthop)
                .bind(id)
                .execute(&self.pool)
                .await;
            }
        }
        self.bump_standard_attr(cur.standard_attr_id, description).await?;
        self.get_router(id).await
    }

    pub async fn add_router_interface(
        &self,
        router_id: &str,
        subnet_id: Option<&str>,
        port_id: Option<&str>,
    ) -> Result<Value, DbError> {
        let router = self.get_router(router_id).await?;
        let port = if let Some(pid) = port_id {
            self.update_port(
                pid,
                None,
                None,
                None,
                Some(router_id),
                Some("network:router_interface"),
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .await?
        } else if let Some(sid) = subnet_id {
            let sub = self.get_subnet(sid).await?;
            let gw_req = sub.gateway_ip.as_ref().map(|g| {
                vec![json!({ "subnet_id": sub.id, "ip_address": g })]
            });
            self.create_port(
                &router.project_id,
                &sub.network_id,
                "",
                "",
                None,
                true,
                router_id,
                "network:router_interface",
                gw_req.as_deref(),
                Some(&[]),
                Some(false),
                None,
                None,
                None,
                &[],
            )
            .await?
        } else {
            return Err(DbError::BadRequest("Must specify either subnet_id or port_id".into()));
        };

        let _ = sqlx::query::<MySql>(
            "INSERT IGNORE INTO routerports (router_id, port_id, port_type) VALUES (?, ?, 'network:router_interface')",
        )
        .bind(router_id)
        .bind(&port.id)
        .execute(&self.pool)
        .await;

        let subnet_ids: Vec<String> = port.fixed_ips.iter().map(|f| f.subnet_id.clone()).collect();
        Ok(json!({
            "id": router.id,
            "tenant_id": router.project_id,
            "project_id": router.project_id,
            "port_id": port.id,
            "network_id": port.network_id,
            "subnet_id": subnet_ids.first().cloned().unwrap_or_default(),
            "subnet_ids": subnet_ids
        }))
    }

    pub async fn remove_router_interface(
        &self,
        router_id: &str,
        subnet_id: Option<&str>,
        port_id: Option<&str>,
    ) -> Result<Value, DbError> {
        let router = self.get_router(router_id).await?;
        if let Some(pid) = port_id {
            // 1:1 with l3_db.py:_remove_interface_by_port
            let attached: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM routerports WHERE router_id = ? AND port_id = ? AND port_type != 'network:router_gateway'",
            )
            .bind(router_id)
            .bind(pid)
            .fetch_one(&self.pool)
            .await?;
            if attached == 0 {
                return Err(DbError::NotFound(format!(
                    "Router {router_id} does not have an interface with port {pid}"
                )));
            }
            let target_port = self.get_port(pid).await?;
            let port_subnet_ids: Vec<String> = target_port
                .fixed_ips
                .iter()
                .map(|f| f.subnet_id.clone())
                .collect();
            if let Some(sid) = subnet_id
                && !port_subnet_ids.iter().any(|s| s == sid)
            {
                return Err(DbError::BadRequest(format!(
                    "Subnet {sid} does not belong to port {pid}"
                )));
            }
            let _ = sqlx::query::<MySql>(
                "DELETE FROM routerports WHERE router_id = ? AND port_id = ?",
            )
            .bind(router_id)
            .bind(&target_port.id)
            .execute(&self.pool)
            .await;
            let _ = self.delete_port(&target_port.id).await;
            Ok(json!({
                "id": router.id,
                "tenant_id": router.project_id,
                "project_id": router.project_id,
                "port_id": target_port.id,
                "network_id": target_port.network_id,
                "subnet_id": port_subnet_ids.first().cloned().unwrap_or_default(),
                "subnet_ids": port_subnet_ids,
                "port_deleted": true
            }))
        } else if let Some(sid) = subnet_id {
            // 1:1 with l3_db.py:_remove_interface_by_subnet (supports multi-subnet ports)
            let rp_ids: Vec<String> = sqlx::query_scalar(
                "SELECT port_id FROM routerports WHERE router_id = ? AND port_type != 'network:router_gateway'",
            )
            .bind(router_id)
            .fetch_all(&self.pool)
            .await?;
            let mut matched_port = None;
            for rpid in rp_ids {
                if let Ok(p) = self.get_port(&rpid).await
                    && p.fixed_ips.iter().any(|f| f.subnet_id == sid)
                {
                    matched_port = Some(p);
                    break;
                }
            }
            let target_port = matched_port.ok_or_else(|| {
                DbError::NotFound(format!("Router interface for subnet {sid}"))
            })?;
            let port_subnet_ids: Vec<String> = target_port
                .fixed_ips
                .iter()
                .map(|f| f.subnet_id.clone())
                .collect();
            let port_deleted = if port_subnet_ids.len() > 1 {
                self.remove_port_fixed_ip_for_subnet(&target_port.id, sid).await?;
                false
            } else {
                let _ = sqlx::query::<MySql>(
                    "DELETE FROM routerports WHERE router_id = ? AND port_id = ?",
                )
                .bind(router_id)
                .bind(&target_port.id)
                .execute(&self.pool)
                .await;
                let _ = self.delete_port(&target_port.id).await;
                true
            };
            Ok(json!({
                "id": router.id,
                "tenant_id": router.project_id,
                "project_id": router.project_id,
                "port_id": target_port.id,
                "network_id": target_port.network_id,
                "subnet_id": sid,
                "subnet_ids": vec![sid],
                "port_deleted": port_deleted
            }))
        } else {
            Err(DbError::BadRequest("Must specify subnet_id or port_id".into()))
        }
    }

    pub async fn delete_router(&self, id: &str) -> Result<(), DbError> {
        let cur = self.get_router(id).await?;
        let if_cnt: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM routerports WHERE router_id = ? AND port_type != 'network:router_gateway'",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        if if_cnt > 0 {
            return Err(DbError::Conflict(format!("Router {id} still has interfaces")));
        }
        let fip_cnt: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM floatingips WHERE router_id = ?")
                .bind(id)
                .fetch_one(&self.pool)
                .await?;
        if fip_cnt > 0 {
            return Err(DbError::Conflict(format!(
                "Router {id} still has floating IPs associated"
            )));
        }
        let vpn_cnt: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM vpnservices WHERE router_id = ?")
                .bind(id)
                .fetch_one(&self.pool)
                .await?;
        if vpn_cnt > 0 {
            return Err(DbError::Conflict(format!(
                "Router {id} still has VPN services associated"
            )));
        }
        if let Some(gpid) = &cur.gw_port_id {
            sqlx::query::<MySql>("DELETE FROM routerports WHERE router_id = ?")
                .bind(id)
                .execute(&self.pool)
                .await?;
            sqlx::query::<MySql>("UPDATE routers SET gw_port_id = NULL WHERE id = ?")
                .bind(id)
                .execute(&self.pool)
                .await?;
            self.delete_port_internal(gpid, true).await?;
        }
        sqlx::query::<MySql>("DELETE FROM routerl3agentbindings WHERE router_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM conntrack_helpers WHERE router_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM ndp_proxies WHERE router_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM routerroutes WHERE router_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM router_extra_attributes WHERE router_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM qos_router_gw_policy_bindings WHERE router_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM routers WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        self.delete_standard_attr(cur.standard_attr_id).await?;
        Ok(())
    }

    // --- Floating IPs ---

    pub async fn list_floatingips(&self) -> Result<Vec<FloatingIpRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT f.id, f.project_id, f.floating_ip_address, f.floating_network_id,
                    f.floating_port_id, f.fixed_port_id, f.fixed_ip_address, f.router_id,
                    f.status, f.standard_attr_id,
                    sa.revision_number, sa.description, sa.created_at, sa.updated_at,
                    qfp.policy_id AS qos_policy_id
             FROM floatingips f
             JOIN standardattributes sa ON sa.id = f.standard_attr_id
             LEFT JOIN qos_fip_policy_bindings qfp ON qfp.fip_id = f.id
             ORDER BY sa.created_at DESC, f.id",
        )
        .fetch_all(&self.pool)
        .await?;
        let tags_map = self.load_tags_map().await.unwrap_or_default();
        let pf_rows = sqlx::query(
            "SELECT id, floatingip_id, internal_neutron_port_id, protocol, internal_ip_address,
                    internal_port_start, internal_port_end, external_port_start, external_port_end
             FROM portforwardings",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut pf_map: std::collections::HashMap<String, Vec<Value>> =
            std::collections::HashMap::new();
        for pfr in &pf_rows {
            if let Ok(fid) = pfr.try_get::<String, _>("floatingip_id")
                && let Ok(pf_val) = Self::port_forwarding_row_json(pfr)
            {
                pf_map.entry(fid).or_default().push(pf_val);
            }
        }
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id")?;
            let std_id: i64 = r.try_get("standard_attr_id")?;
            let port_forwardings = pf_map.remove(&id).unwrap_or_default();
            out.push(FloatingIpRecord {
                id,
                project_id: r.try_get::<Option<String>, _>("project_id")?.unwrap_or_default(),
                floating_ip_address: r.try_get("floating_ip_address")?,
                floating_network_id: r.try_get("floating_network_id")?,
                floating_port_id: r.try_get("floating_port_id")?,
                fixed_port_id: r.try_get("fixed_port_id")?,
                fixed_ip_address: r.try_get("fixed_ip_address")?,
                router_id: r.try_get("router_id")?,
                status: r.try_get::<Option<String>, _>("status")?.unwrap_or_else(|| "DOWN".into()),
                qos_policy_id: r.try_get("qos_policy_id")?,
                standard_attr_id: std_id,
                revision_number: r.try_get::<Option<i64>, _>("revision_number")?.unwrap_or(0),
                description: r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
                created_at: r.try_get("created_at")?,
                updated_at: r.try_get("updated_at")?,
                tags: tags_map.get(&std_id).cloned().unwrap_or_default(),
                port_forwardings,
            });
        }
        Ok(out)
    }

    pub async fn get_floatingip(&self, id: &str) -> Result<FloatingIpRecord, DbError> {
        self.list_floatingips()
            .await?
            .into_iter()
            .find(|f| f.id == id)
            .ok_or_else(|| DbError::NotFound(format!("FloatingIP {id}")))
    }

    /// Exact 1:1 with `neutron/db/l3_db.py:get_router_for_floatingip`:
    /// finds routers connecting `internal_port.network_id` / `internal_subnet.id`
    /// (`port_type IN ROUTER_INTERFACE_OWNERS`) to `external_network_id`
    /// (`gw_port.device_owner = 'network:router_gateway'`).
    /// Prefers the router whose interface IP equals `internal_subnet.gateway_ip`,
    /// otherwise returns the first matching router. Never falls back to an
    /// unrelated tenant's router.
    pub async fn resolve_router_for_floatingip(
        &self,
        floating_network_id: &str,
        port: &crate::models::PortRecord,
        fixed_ip_target: Option<&str>,
    ) -> Result<String, DbError> {
        let target_fip = fixed_ip_target
            .and_then(|ip| port.fixed_ips.iter().find(|f| f.ip_address == ip))
            .or_else(|| port.fixed_ips.first())
            .ok_or_else(|| {
                DbError::BadRequest(format!(
                    "Port {} has no fixed IP matching {:?}",
                    port.id, fixed_ip_target
                ))
            })?;
        let target_subnet_id = target_fip.subnet_id.as_str();
        let subnet_gw_ip: Option<String> = self
            .get_subnet(target_subnet_id)
            .await
            .ok()
            .and_then(|s| s.gateway_ip)
            .filter(|g| !g.is_empty());

        let rows = sqlx::query(
            "SELECT DISTINCT rp.router_id, ia.ip_address
             FROM routerports rp
             JOIN ports p ON p.id = rp.port_id
             JOIN ipallocations ia ON ia.port_id = p.id
             JOIN ports gw_port ON gw_port.device_id = rp.router_id
             WHERE p.network_id = ?
               AND rp.port_type IN (
                   'network:router_interface',
                   'network:router_interface_distributed',
                   'network:ha_router_replicated_interface'
               )
               AND ia.subnet_id = ?
               AND gw_port.network_id = ?
               AND gw_port.device_owner = 'network:router_gateway'",
        )
        .bind(&port.network_id)
        .bind(target_subnet_id)
        .bind(floating_network_id)
        .fetch_all(&self.pool)
        .await?;

        let mut first_router_id: Option<String> = None;
        for row in rows {
            let rid: String = row.try_get("router_id")?;
            let iface_ip: String = row.try_get("ip_address")?;
            if subnet_gw_ip.as_deref() == Some(iface_ip.as_str()) {
                return Ok(rid);
            }
            if first_router_id.is_none() {
                first_router_id = Some(rid);
            }
        }
        first_router_id.ok_or_else(|| {
            DbError::NotFound(format!(
                "External network {floating_network_id} is not reachable from subnet {target_subnet_id}"
            ))
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_floatingip(
        &self,
        project_id: &str,
        floating_network_id: &str,
        subnet_id: Option<&str>,
        floating_ip_address: Option<&str>,
        port_id: Option<&str>,
        fixed_ip_address: Option<&str>,
        description: &str,
    ) -> Result<FloatingIpRecord, DbError> {
        let id = Uuid::new_v4().to_string();
        let req_ips = if subnet_id.is_some() || floating_ip_address.is_some() {
            let mut m = serde_json::Map::new();
            if let Some(s) = subnet_id {
                m.insert("subnet_id".into(), json!(s));
            }
            if let Some(ip) = floating_ip_address {
                m.insert("ip_address".into(), json!(ip));
            }
            Some(vec![Value::Object(m)])
        } else {
            None
        };
        let fip_port = self
            .create_port(
                project_id,
                floating_network_id,
                "",
                "",
                None,
                true,
                &id,
                "network:floatingip",
                req_ips.as_deref(),
                Some(&[]),
                Some(false),
                None,
                None,
                None,
                &[],
            )
            .await?;
        let fip_addr = fip_port
            .fixed_ips
            .first()
            .map(|f| f.ip_address.clone())
            .ok_or_else(|| DbError::BadRequest("External network has no IPv4 subnet to allocate floating IP".into()))?;

        let (resolved_fixed_ip, router_id, status) = if let Some(pid) = port_id {
            let p = self.get_port(pid).await?;
            let fip_target = fixed_ip_address
                .map(String::from)
                .or_else(|| p.fixed_ips.first().map(|x| x.ip_address.clone()));
            let rid = match self
                .resolve_router_for_floatingip(floating_network_id, &p, fip_target.as_deref())
                .await
            {
                Ok(r) => Some(r),
                Err(e) => {
                    let _ = self.delete_port(&fip_port.id).await;
                    return Err(e);
                }
            };
            (fip_target, rid, "ACTIVE")
        } else {
            (None, None, "DOWN")
        };

        let std_id = self.create_standard_attr("floatingips", description).await?;
        sqlx::query::<MySql>(
            "INSERT INTO floatingips
             (project_id, id, floating_ip_address, floating_network_id, floating_port_id,
              fixed_port_id, fixed_ip_address, router_id, status, standard_attr_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&id)
        .bind(&fip_addr)
        .bind(floating_network_id)
        .bind(&fip_port.id)
        .bind(port_id)
        .bind(resolved_fixed_ip.as_deref())
        .bind(router_id.as_deref())
        .bind(status)
        .bind(std_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;

        self.get_floatingip(&id).await
    }

    pub async fn update_floatingip(
        &self,
        id: &str,
        port_id: Option<Option<&str>>,
        fixed_ip_address: Option<&str>,
        description: Option<&str>,
    ) -> Result<FloatingIpRecord, DbError> {
        let cur = self.get_floatingip(id).await?;
        let (new_port_id, new_fixed_ip, new_router_id, new_status) = match port_id {
            Some(None) => (None, None, None, "DOWN".to_string()),
            Some(Some(pid)) => {
                let p = self.get_port(pid).await?;
                let fip_target = fixed_ip_address
                    .map(String::from)
                    .or_else(|| p.fixed_ips.first().map(|x| x.ip_address.clone()));
                let rid = self
                    .resolve_router_for_floatingip(
                        &cur.floating_network_id,
                        &p,
                        fip_target.as_deref(),
                    )
                    .await?;
                (Some(pid.to_string()), fip_target, Some(rid), "ACTIVE".to_string())
            }
            None => (
                cur.fixed_port_id.clone(),
                cur.fixed_ip_address.clone(),
                cur.router_id.clone(),
                cur.status.clone(),
            ),
        };
        sqlx::query::<MySql>(
            "UPDATE floatingips SET fixed_port_id = ?, fixed_ip_address = ?, last_known_router_id = ?, router_id = ?, status = ? WHERE id = ?",
        )
        .bind(new_port_id.as_deref())
        .bind(new_fixed_ip.as_deref())
        .bind(cur.router_id.as_deref())
        .bind(new_router_id.as_deref())
        .bind(&new_status)
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.bump_standard_attr(cur.standard_attr_id, description).await?;
        self.get_floatingip(id).await
    }

    pub async fn set_floatingip_router_id(
        &self,
        id: &str,
        router_id: Option<&str>,
    ) -> Result<(), DbError> {
        sqlx::query::<MySql>(
            "UPDATE floatingips SET router_id = ?, last_known_router_id = COALESCE(router_id, last_known_router_id) WHERE id = ?",
        )
        .bind(router_id)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_router_gw_qos_policy(
        &self,
        router_id: &str,
        qos_policy_id: Option<&str>,
    ) -> Result<(), DbError> {
        sqlx::query::<MySql>("DELETE FROM qos_router_gw_policy_bindings WHERE router_id = ?")
            .bind(router_id)
            .execute(&self.pool)
            .await?;
        if let Some(pid) = qos_policy_id.map(str::trim).filter(|s| !s.is_empty()) {
            let _ = self.get_qos_policy(pid).await?;
            sqlx::query::<MySql>(
                "INSERT INTO qos_router_gw_policy_bindings (policy_id, router_id) VALUES (?, ?)",
            )
            .bind(pid)
            .bind(router_id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        }
        Ok(())
    }

    pub async fn set_floatingip_qos_policy(
        &self,
        fip_id: &str,
        qos_policy_id: Option<&str>,
    ) -> Result<(), DbError> {
        sqlx::query::<MySql>("DELETE FROM qos_fip_policy_bindings WHERE fip_id = ?")
            .bind(fip_id)
            .execute(&self.pool)
            .await?;
        if let Some(pid) = qos_policy_id.map(str::trim).filter(|s| !s.is_empty()) {
            let _ = self.get_qos_policy(pid).await?;
            sqlx::query::<MySql>(
                "INSERT INTO qos_fip_policy_bindings (policy_id, fip_id) VALUES (?, ?)",
            )
            .bind(pid)
            .bind(fip_id)
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        }
        Ok(())
    }

    pub async fn delete_floatingip(&self, id: &str) -> Result<FloatingIpRecord, DbError> {
        let cur = self.get_floatingip(id).await?;
        let _ = sqlx::query::<MySql>("DELETE FROM portforwardings WHERE floatingip_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await;
        sqlx::query::<MySql>("DELETE FROM qos_fip_policy_bindings WHERE fip_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        sqlx::query::<MySql>("DELETE FROM floatingips WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        let _ = self.delete_port(&cur.floating_port_id).await;
        self.delete_standard_attr(cur.standard_attr_id).await?;
        Ok(cur)
    }

    // --- Floating IP Port Forwardings ---

    fn port_forwarding_row_json(r: &sqlx::mysql::MySqlRow) -> Result<Value, DbError> {
        let id: String = r.try_get("id")?;
        let internal_port_id: String = r.try_get("internal_neutron_port_id")?;
        let protocol: String = r.try_get("protocol")?;
        let internal_ip: String = r.try_get("internal_ip_address")?;
        let i_start: i32 = r.try_get("internal_port_start")?;
        let i_end: i32 = r.try_get("internal_port_end")?;
        let e_start: i32 = r.try_get("external_port_start")?;
        let e_end: i32 = r.try_get("external_port_end")?;
        let mut obj = serde_json::Map::new();
        obj.insert("id".into(), json!(id));
        obj.insert("internal_port_id".into(), json!(internal_port_id));
        obj.insert("protocol".into(), json!(protocol));
        obj.insert("internal_ip_address".into(), json!(internal_ip));
        obj.insert("internal_port".into(), json!(i_start));
        obj.insert("external_port".into(), json!(e_start));
        obj.insert("internal_port_start".into(), json!(i_start));
        obj.insert("internal_port_end".into(), json!(i_end));
        obj.insert("external_port_start".into(), json!(e_start));
        obj.insert("external_port_end".into(), json!(e_end));
        if i_start != i_end {
            obj.insert("internal_port_range".into(), json!(format!("{i_start}:{i_end}")));
        }
        if e_start != e_end {
            obj.insert("external_port_range".into(), json!(format!("{e_start}:{e_end}")));
        }
        Ok(Value::Object(obj))
    }

    pub async fn list_port_forwardings(&self, fip_id: &str) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT id, floatingip_id, internal_neutron_port_id, protocol, internal_ip_address,
                    internal_port_start, internal_port_end, external_port_start, external_port_end
             FROM portforwardings WHERE floatingip_id = ?",
        )
        .bind(fip_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(Self::port_forwarding_row_json(&r)?);
        }
        Ok(out)
    }

    /// Lists all floating IP port forwardings joined with parent floating IP metadata
    /// (used by `maintenance.rs` for Neutron MariaDB <-> OVN NB drift auditing).
    pub async fn list_all_port_forwardings_with_fip(&self) -> Result<Vec<Value>, DbError> {
        let rows = sqlx::query(
            "SELECT pf.id, pf.floatingip_id, pf.internal_neutron_port_id, pf.protocol,
                    pf.internal_ip_address, pf.internal_port_start, pf.internal_port_end,
                    pf.external_port_start, pf.external_port_end,
                    f.floating_ip_address, f.router_id
             FROM portforwardings pf
             JOIN floatingips f ON f.id = pf.floatingip_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let mut val = Self::port_forwarding_row_json(&r)?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "floatingip_id".into(),
                    json!(r.try_get::<String, _>("floatingip_id")?),
                );
                obj.insert(
                    "floating_ip_address".into(),
                    json!(r.try_get::<String, _>("floating_ip_address")?),
                );
                obj.insert(
                    "router_id".into(),
                    json!(r.try_get::<Option<String>, _>("router_id")?),
                );
            }
            out.push(val);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_port_forwarding_range(
        &self,
        fip_id: &str,
        internal_port_id: &str,
        protocol: &str,
        internal_ip: &str,
        internal_port_start: i32,
        internal_port_end: i32,
        external_port_start: i32,
        external_port_end: i32,
    ) -> Result<Value, DbError> {
        let _ = self.get_floatingip(fip_id).await?;
        let id = Uuid::new_v4().to_string();
        let std_id = self.create_standard_attr("portforwardings", "").await?;
        sqlx::query::<MySql>(
            "INSERT INTO portforwardings
             (id, floatingip_id, internal_neutron_port_id, protocol, standard_attr_id,
              internal_ip_address, internal_port_start, internal_port_end, external_port_start, external_port_end)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(fip_id)
        .bind(internal_port_id)
        .bind(protocol)
        .bind(std_id)
        .bind(internal_ip)
        .bind(internal_port_start)
        .bind(internal_port_end)
        .bind(external_port_start)
        .bind(external_port_end)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_port_forwarding(fip_id, &id).await
    }

    pub async fn create_port_forwarding(
        &self,
        fip_id: &str,
        internal_port_id: &str,
        protocol: &str,
        internal_ip: &str,
        internal_port: i32,
        external_port: i32,
    ) -> Result<Value, DbError> {
        self.create_port_forwarding_range(
            fip_id,
            internal_port_id,
            protocol,
            internal_ip,
            internal_port,
            internal_port,
            external_port,
            external_port,
        )
        .await
    }

    pub async fn get_port_forwarding(&self, fip_id: &str, pf_id: &str) -> Result<Value, DbError> {
        self.list_port_forwardings(fip_id)
            .await?
            .into_iter()
            .find(|pf| pf["id"].as_str() == Some(pf_id))
            .ok_or_else(|| DbError::NotFound(format!("PortForwarding {pf_id}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_port_forwarding_range(
        &self,
        fip_id: &str,
        pf_id: &str,
        internal_port_id: Option<&str>,
        protocol: Option<&str>,
        internal_ip: Option<&str>,
        internal_port_start: Option<i32>,
        internal_port_end: Option<i32>,
        external_port_start: Option<i32>,
        external_port_end: Option<i32>,
    ) -> Result<Value, DbError> {
        let cur = self.get_port_forwarding(fip_id, pf_id).await?;
        let ip_id = internal_port_id.unwrap_or(cur["internal_port_id"].as_str().unwrap_or_default());
        let proto = protocol.unwrap_or(cur["protocol"].as_str().unwrap_or("tcp"));
        let iip = internal_ip.unwrap_or(cur["internal_ip_address"].as_str().unwrap_or_default());
        let i_start = internal_port_start.unwrap_or(cur["internal_port_start"].as_i64().unwrap_or(0) as i32);
        let i_end = internal_port_end.unwrap_or(
            internal_port_start.unwrap_or(cur["internal_port_end"].as_i64().unwrap_or(i64::from(i_start)) as i32),
        );
        let e_start = external_port_start.unwrap_or(cur["external_port_start"].as_i64().unwrap_or(0) as i32);
        let e_end = external_port_end.unwrap_or(
            external_port_start.unwrap_or(cur["external_port_end"].as_i64().unwrap_or(i64::from(e_start)) as i32),
        );
        sqlx::query::<MySql>(
            "UPDATE portforwardings
             SET internal_neutron_port_id = ?, protocol = ?, internal_ip_address = ?,
                 internal_port_start = ?, internal_port_end = ?, external_port_start = ?, external_port_end = ?
             WHERE floatingip_id = ? AND id = ?",
        )
        .bind(ip_id)
        .bind(proto)
        .bind(iip)
        .bind(i_start)
        .bind(i_end)
        .bind(e_start)
        .bind(e_end)
        .bind(fip_id)
        .bind(pf_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_port_forwarding(fip_id, pf_id).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_port_forwarding(
        &self,
        fip_id: &str,
        pf_id: &str,
        internal_port_id: Option<&str>,
        protocol: Option<&str>,
        internal_ip: Option<&str>,
        internal_port: Option<i32>,
        external_port: Option<i32>,
    ) -> Result<Value, DbError> {
        self.update_port_forwarding_range(
            fip_id,
            pf_id,
            internal_port_id,
            protocol,
            internal_ip,
            internal_port,
            internal_port,
            external_port,
            external_port,
        )
        .await
    }

    pub async fn delete_port_forwarding(&self, fip_id: &str, pf_id: &str) -> Result<(), DbError> {
        let res = sqlx::query::<MySql>(
            "DELETE FROM portforwardings WHERE floatingip_id = ? AND id = ?",
        )
        .bind(fip_id)
        .bind(pf_id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("PortForwarding {pf_id}")));
        }
        Ok(())
    }

    // --- Conntrack Helpers ---

    pub async fn get_conntrack_helper(&self, router_id: &str, ch_id: &str) -> Result<Value, DbError> {
        self.list_conntrack_helpers(router_id)
            .await?
            .into_iter()
            .find(|c| c["id"].as_str() == Some(ch_id))
            .ok_or_else(|| DbError::NotFound(format!("ConntrackHelper {ch_id}")))
    }

    pub async fn create_conntrack_helper(
        &self,
        router_id: &str,
        protocol: &str,
        port: i32,
        helper: &str,
    ) -> Result<Value, DbError> {
        let _ = self.get_router(router_id).await?;
        let id = Uuid::new_v4().to_string();
        sqlx::query::<MySql>(
            "INSERT INTO conntrack_helpers (id, router_id, protocol, port, helper) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(router_id)
        .bind(protocol)
        .bind(port)
        .bind(helper)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(json!({
            "id": id,
            "router_id": router_id,
            "protocol": protocol,
            "port": port,
            "helper": helper
        }))
    }

    pub async fn update_conntrack_helper(
        &self,
        router_id: &str,
        ch_id: &str,
        protocol: Option<&str>,
        port: Option<i32>,
        helper: Option<&str>,
    ) -> Result<Value, DbError> {
        let cur = self.get_conntrack_helper(router_id, ch_id).await?;
        let proto = protocol.unwrap_or(cur["protocol"].as_str().unwrap_or("tcp"));
        let p = port.unwrap_or(cur["port"].as_i64().unwrap_or(0) as i32);
        let h = helper.unwrap_or(cur["helper"].as_str().unwrap_or_default());
        sqlx::query::<MySql>(
            "UPDATE conntrack_helpers SET protocol = ?, port = ?, helper = ? WHERE router_id = ? AND id = ?",
        )
        .bind(proto)
        .bind(p)
        .bind(h)
        .bind(router_id)
        .bind(ch_id)
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        self.get_conntrack_helper(router_id, ch_id).await
    }

    pub async fn delete_conntrack_helper(&self, router_id: &str, ch_id: &str) -> Result<(), DbError> {
        let res = sqlx::query::<MySql>(
            "DELETE FROM conntrack_helpers WHERE router_id = ? AND id = ?",
        )
        .bind(router_id)
        .bind(ch_id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("ConntrackHelper {ch_id}")));
        }
        Ok(())
    }
}
