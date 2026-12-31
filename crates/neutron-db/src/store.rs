use crate::error::DbError;
use sqlx::{
    MySql, Pool, Row,
    mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlSslMode},
};
use std::collections::HashMap;
use std::str::FromStr;
use std::time::Duration;

#[derive(Clone)]
pub struct NeutronStore {
    pub pool: Pool<MySql>,
}

impl NeutronStore {
    pub async fn connect(database_url: &str, ssl_ca: Option<&str>) -> Result<Self, DbError> {
        let mut opts = MySqlConnectOptions::from_str(database_url)?;
        if let Some(ca) = ssl_ca {
            if std::path::Path::new(ca).exists() {
                opts = opts.ssl_mode(MySqlSslMode::VerifyCa).ssl_ca(ca);
            }
        }
        let pool = MySqlPoolOptions::new()
            .max_connections(32)
            .min_connections(2)
            .acquire_timeout(Duration::from_secs(10))
            .idle_timeout(Duration::from_secs(120))
            .max_lifetime(Duration::from_secs(1800))
            .test_before_acquire(true)
            .connect_with(opts)
            .await?;
        Ok(Self { pool })
    }

    pub async fn health_check(&self) -> Result<(), DbError> {
        sqlx::query("SELECT 1").fetch_one(&self.pool).await?;
        Ok(())
    }

    /// Creates a new `standardattributes` row and returns its auto-increment `id`.
    pub async fn create_standard_attr(
        &self,
        resource_type: &str,
        description: &str,
    ) -> Result<i64, DbError> {
        let res = sqlx::query::<MySql>(
            "INSERT INTO standardattributes (resource_type, created_at, updated_at, description, revision_number)
             VALUES (?, UTC_TIMESTAMP(), UTC_TIMESTAMP(), ?, 0)",
        )
        .bind(resource_type)
        .bind(description)
        .execute(&self.pool)
        .await?;
        Ok(res.last_insert_id() as i64)
    }

    pub async fn bump_standard_attr(
        &self,
        std_id: i64,
        description: Option<&str>,
    ) -> Result<(), DbError> {
        if let Some(desc) = description {
            sqlx::query::<MySql>(
                "UPDATE standardattributes
                 SET description = ?, revision_number = revision_number + 1, updated_at = UTC_TIMESTAMP()
                 WHERE id = ?",
            )
            .bind(desc)
            .bind(std_id)
            .execute(&self.pool)
            .await?;
        } else {
            sqlx::query::<MySql>(
                "UPDATE standardattributes
                 SET revision_number = revision_number + 1, updated_at = UTC_TIMESTAMP()
                 WHERE id = ?",
            )
            .bind(std_id)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    pub async fn delete_standard_attr(&self, std_id: i64) -> Result<(), DbError> {
        let _ = sqlx::query::<MySql>("DELETE FROM tags WHERE standard_attr_id = ?")
            .bind(std_id)
            .execute(&self.pool)
            .await;
        let _ = sqlx::query::<MySql>("DELETE FROM standardattributes WHERE id = ?")
            .bind(std_id)
            .execute(&self.pool)
            .await;
        Ok(())
    }

    pub async fn load_tags_map(&self) -> Result<HashMap<i64, Vec<String>>, DbError> {
        let rows = sqlx::query(
            "SELECT standard_attr_id, CAST(tag AS CHAR) AS tag FROM tags ORDER BY tag",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut map: HashMap<i64, Vec<String>> = HashMap::new();
        for r in rows {
            let id: i64 = r.try_get("standard_attr_id")?;
            let tag = r
                .try_get::<String, _>("tag")
                .or_else(|_| {
                    r.try_get::<Vec<u8>, _>("tag")
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                })?;
            map.entry(id).or_default().push(tag);
        }
        Ok(map)
    }

    pub async fn list_tags(&self, std_id: i64) -> Result<Vec<String>, DbError> {
        let rows = sqlx::query(
            "SELECT CAST(tag AS CHAR) AS tag FROM tags WHERE standard_attr_id = ? ORDER BY tag",
        )
        .bind(std_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let tag = r
                .try_get::<String, _>("tag")
                .or_else(|_| {
                    r.try_get::<Vec<u8>, _>("tag")
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                })?;
            out.push(tag);
        }
        Ok(out)
    }

    pub async fn replace_tags(&self, std_id: i64, tags: &[String]) -> Result<Vec<String>, DbError> {
        sqlx::query::<MySql>("DELETE FROM tags WHERE standard_attr_id = ?")
            .bind(std_id)
            .execute(&self.pool)
            .await?;
        for t in tags {
            let _ = sqlx::query::<MySql>(
                "INSERT IGNORE INTO tags (standard_attr_id, tag) VALUES (?, ?)",
            )
            .bind(std_id)
            .bind(t)
            .execute(&self.pool)
            .await?;
        }
        self.bump_standard_attr(std_id, None).await?;
        self.list_tags(std_id).await
    }

    pub async fn add_tag(&self, std_id: i64, tag: &str) -> Result<(), DbError> {
        sqlx::query::<MySql>("INSERT IGNORE INTO tags (standard_attr_id, tag) VALUES (?, ?)")
            .bind(std_id)
            .bind(tag)
            .execute(&self.pool)
            .await?;
        self.bump_standard_attr(std_id, None).await?;
        Ok(())
    }

    pub async fn remove_tag(&self, std_id: i64, tag: &str) -> Result<(), DbError> {
        let res = sqlx::query::<MySql>("DELETE FROM tags WHERE standard_attr_id = ? AND tag = ?")
            .bind(std_id)
            .bind(tag)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("Tag {tag}")));
        }
        self.bump_standard_attr(std_id, None).await?;
        Ok(())
    }

    pub async fn remove_all_tags(&self, std_id: i64) -> Result<(), DbError> {
        sqlx::query::<MySql>("DELETE FROM tags WHERE standard_attr_id = ?")
            .bind(std_id)
            .execute(&self.pool)
            .await?;
        self.bump_standard_attr(std_id, None).await?;
        Ok(())
    }

    pub async fn resolve_standard_attr_id(
        &self,
        resource_table: &str,
        resource_id: &str,
    ) -> Result<i64, DbError> {
        let table = match resource_table {
            "networks" | "subnets" | "subnetpools" | "ports" | "securitygroups" | "routers"
            | "floatingips" | "qos_policies" | "trunks" | "network_segment_ranges"
            | "address_groups" => resource_table,
            _ => return Err(DbError::BadRequest(format!("Unsupported tag resource: {resource_table}"))),
        };
        let sql = format!("SELECT standard_attr_id FROM {table} WHERE id = ? LIMIT 1");
        let row = sqlx::query(&sql)
            .bind(resource_id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| DbError::NotFound(format!("{resource_table}/{resource_id}")))?;
        Ok(row.try_get("standard_attr_id")?)
    }

    /// Synchronize Neutron MariaDB schema 1:1 with `stable/2026.2` (`5c85685d616d` + `c7f8d9e0f1a2`)
    /// plus FWaaS v2 and BGP Dynamic Routing extension tables.
    pub async fn db_sync(&self) -> Result<(), DbError> {
        let raw_sql = include_str!("schema_2026_2.sql");
        let mut conn = self.pool.acquire().await?;
        sqlx::query("SET FOREIGN_KEY_CHECKS = 0")
            .execute(&mut *conn)
            .await?;
        for stmt in raw_sql.split(';') {
            let trimmed = stmt.trim();
            if trimmed.is_empty() || trimmed.starts_with("--") {
                continue;
            }
            sqlx::query(trimmed).execute(&mut *conn).await?;
        }
        let extra_ddls = [
            "CREATE TABLE IF NOT EXISTS firewall_policies_v2 (
                id VARCHAR(36) NOT NULL,
                project_id VARCHAR(255) DEFAULT NULL,
                name VARCHAR(255) DEFAULT NULL,
                description VARCHAR(255) DEFAULT NULL,
                shared TINYINT(1) DEFAULT 0,
                audited TINYINT(1) DEFAULT 0,
                PRIMARY KEY (id),
                KEY ix_firewall_policies_v2_project_id (project_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS firewall_rules_v2 (
                id VARCHAR(36) NOT NULL,
                project_id VARCHAR(255) DEFAULT NULL,
                name VARCHAR(255) DEFAULT NULL,
                description VARCHAR(255) DEFAULT NULL,
                protocol VARCHAR(40) DEFAULT NULL,
                ip_version INT(11) NOT NULL DEFAULT 4,
                source_ip_address VARCHAR(46) DEFAULT NULL,
                destination_ip_address VARCHAR(46) DEFAULT NULL,
                source_port_range_min INT(11) DEFAULT NULL,
                source_port_range_max INT(11) DEFAULT NULL,
                destination_port_range_min INT(11) DEFAULT NULL,
                destination_port_range_max INT(11) DEFAULT NULL,
                action VARCHAR(32) DEFAULT 'deny',
                enabled TINYINT(1) DEFAULT 1,
                shared TINYINT(1) DEFAULT 0,
                PRIMARY KEY (id),
                KEY ix_firewall_rules_v2_project_id (project_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS firewall_policy_rule_associations_v2 (
                firewall_policy_id VARCHAR(36) NOT NULL,
                firewall_rule_id VARCHAR(36) NOT NULL,
                position INT(11) DEFAULT NULL,
                PRIMARY KEY (firewall_policy_id, firewall_rule_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS firewall_groups_v2 (
                id VARCHAR(36) NOT NULL,
                project_id VARCHAR(255) DEFAULT NULL,
                name VARCHAR(255) DEFAULT NULL,
                description VARCHAR(255) DEFAULT NULL,
                ingress_firewall_policy_id VARCHAR(36) DEFAULT NULL,
                egress_firewall_policy_id VARCHAR(36) DEFAULT NULL,
                admin_state_up TINYINT(1) DEFAULT 1,
                status VARCHAR(16) DEFAULT 'ACTIVE',
                shared TINYINT(1) DEFAULT 0,
                PRIMARY KEY (id),
                KEY ix_firewall_groups_v2_project_id (project_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS bgp_speakers (
                id VARCHAR(36) NOT NULL,
                project_id VARCHAR(255) DEFAULT NULL,
                name VARCHAR(255) NOT NULL,
                local_as INT(11) NOT NULL,
                ip_version INT(11) NOT NULL,
                advertise_floating_ip_host_routes TINYINT(1) NOT NULL DEFAULT 1,
                advertise_tenant_networks TINYINT(1) NOT NULL DEFAULT 1,
                PRIMARY KEY (id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS bgp_peers (
                id VARCHAR(36) NOT NULL,
                project_id VARCHAR(255) DEFAULT NULL,
                name VARCHAR(255) NOT NULL,
                peer_ip VARCHAR(64) NOT NULL,
                remote_as INT(11) NOT NULL,
                auth_type VARCHAR(16) NOT NULL DEFAULT 'none',
                password VARCHAR(255) DEFAULT NULL,
                PRIMARY KEY (id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS bgp_speaker_peer_bindings (
                bgp_speaker_id VARCHAR(36) NOT NULL,
                bgp_peer_id VARCHAR(36) NOT NULL,
                PRIMARY KEY (bgp_speaker_id, bgp_peer_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS bgp_speaker_network_bindings (
                bgp_speaker_id VARCHAR(36) NOT NULL,
                network_id VARCHAR(36) NOT NULL,
                ip_version INT(11) NOT NULL DEFAULT 4,
                PRIMARY KEY (bgp_speaker_id, network_id, ip_version)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS ml2_tunnel_endpoints (
                ip_address VARCHAR(64) NOT NULL,
                id INT(11) NOT NULL AUTO_INCREMENT,
                host VARCHAR(255) DEFAULT NULL,
                tunnel_type VARCHAR(32) NOT NULL DEFAULT 'geneve',
                PRIMARY KEY (id),
                UNIQUE KEY uniq_ml2_tunnel_endpoints0ip_ts (ip_address, tunnel_type)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS alembic_version (
                version_num VARCHAR(32) NOT NULL,
                PRIMARY KEY (version_num)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS alembic_version_vpnaas (
                version_num VARCHAR(32) NOT NULL,
                PRIMARY KEY (version_num)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS ikepolicies (
                project_id VARCHAR(255) DEFAULT NULL,
                id VARCHAR(36) NOT NULL,
                name VARCHAR(255) DEFAULT NULL,
                description VARCHAR(255) DEFAULT NULL,
                auth_algorithm VARCHAR(32) NOT NULL,
                encryption_algorithm VARCHAR(32) NOT NULL,
                phase1_negotiation_mode VARCHAR(32) NOT NULL,
                lifetime_units VARCHAR(32) NOT NULL,
                lifetime_value INT(11) NOT NULL,
                ike_version VARCHAR(16) NOT NULL,
                pfs VARCHAR(32) NOT NULL,
                PRIMARY KEY (id),
                KEY ix_ikepolicies_project_id (project_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS ipsecpolicies (
                project_id VARCHAR(255) DEFAULT NULL,
                id VARCHAR(36) NOT NULL,
                name VARCHAR(255) DEFAULT NULL,
                description VARCHAR(255) DEFAULT NULL,
                transform_protocol VARCHAR(32) NOT NULL,
                auth_algorithm VARCHAR(32) NOT NULL,
                encryption_algorithm VARCHAR(32) NOT NULL,
                encapsulation_mode VARCHAR(32) NOT NULL,
                lifetime_units VARCHAR(32) NOT NULL,
                lifetime_value INT(11) NOT NULL,
                pfs VARCHAR(32) NOT NULL,
                PRIMARY KEY (id),
                KEY ix_ipsecpolicies_project_id (project_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS vpn_endpoint_groups (
                project_id VARCHAR(255) DEFAULT NULL,
                id VARCHAR(36) NOT NULL,
                name VARCHAR(255) DEFAULT NULL,
                description VARCHAR(255) DEFAULT NULL,
                endpoint_type VARCHAR(32) NOT NULL,
                PRIMARY KEY (id),
                KEY ix_vpn_endpoint_groups_project_id (project_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS vpn_endpoints (
                endpoint VARCHAR(255) NOT NULL,
                endpoint_group_id VARCHAR(36) NOT NULL,
                PRIMARY KEY (endpoint, endpoint_group_id),
                KEY endpoint_group_id (endpoint_group_id),
                CONSTRAINT vpn_endpoints_ibfk_1 FOREIGN KEY (endpoint_group_id) REFERENCES vpn_endpoint_groups (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS vpnservices (
                project_id VARCHAR(255) DEFAULT NULL,
                id VARCHAR(36) NOT NULL,
                name VARCHAR(255) DEFAULT NULL,
                description VARCHAR(255) DEFAULT NULL,
                status VARCHAR(16) NOT NULL,
                admin_state_up TINYINT(1) NOT NULL,
                external_v4_ip VARCHAR(16) DEFAULT NULL,
                external_v6_ip VARCHAR(64) DEFAULT NULL,
                subnet_id VARCHAR(36) DEFAULT NULL,
                router_id VARCHAR(36) NOT NULL,
                flavor_id VARCHAR(36) DEFAULT NULL,
                PRIMARY KEY (id),
                KEY ix_vpnservices_project_id (project_id),
                KEY subnet_id (subnet_id),
                KEY router_id (router_id),
                KEY fk_vpnservices_flavors_id (flavor_id),
                CONSTRAINT vpnservices_ibfk_1 FOREIGN KEY (subnet_id) REFERENCES subnets (id),
                CONSTRAINT vpnservices_ibfk_2 FOREIGN KEY (router_id) REFERENCES routers (id),
                CONSTRAINT fk_vpnservices_flavors_id FOREIGN KEY (flavor_id) REFERENCES flavors (id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS ipsec_site_connections (
                project_id VARCHAR(255) DEFAULT NULL,
                id VARCHAR(36) NOT NULL,
                name VARCHAR(255) DEFAULT NULL,
                description VARCHAR(255) DEFAULT NULL,
                peer_address VARCHAR(255) NOT NULL,
                peer_id VARCHAR(255) NOT NULL,
                local_id VARCHAR(255) DEFAULT NULL,
                route_mode VARCHAR(8) NOT NULL,
                mtu INT(11) NOT NULL,
                initiator VARCHAR(32) NOT NULL,
                auth_mode VARCHAR(16) NOT NULL,
                psk VARCHAR(255) NOT NULL,
                dpd_action VARCHAR(32) NOT NULL,
                dpd_interval INT(11) NOT NULL,
                dpd_timeout INT(11) NOT NULL,
                status VARCHAR(16) NOT NULL,
                admin_state_up TINYINT(1) NOT NULL,
                vpnservice_id VARCHAR(36) NOT NULL,
                ipsecpolicy_id VARCHAR(36) NOT NULL,
                ikepolicy_id VARCHAR(36) NOT NULL,
                local_ep_group_id VARCHAR(36) DEFAULT NULL,
                peer_ep_group_id VARCHAR(36) DEFAULT NULL,
                PRIMARY KEY (id),
                KEY ix_ipsec_site_connections_project_id (project_id),
                KEY vpnservice_id (vpnservice_id),
                KEY ipsecpolicy_id (ipsecpolicy_id),
                KEY ikepolicy_id (ikepolicy_id),
                KEY local_ep_group_id (local_ep_group_id),
                KEY peer_ep_group_id (peer_ep_group_id),
                CONSTRAINT ipsec_site_connections_ibfk_1 FOREIGN KEY (vpnservice_id) REFERENCES vpnservices (id),
                CONSTRAINT ipsec_site_connections_ibfk_2 FOREIGN KEY (ipsecpolicy_id) REFERENCES ipsecpolicies (id),
                CONSTRAINT ipsec_site_connections_ibfk_3 FOREIGN KEY (ikepolicy_id) REFERENCES ikepolicies (id),
                CONSTRAINT ipsec_site_connections_ibfk_4 FOREIGN KEY (local_ep_group_id) REFERENCES vpn_endpoint_groups (id),
                CONSTRAINT ipsec_site_connections_ibfk_5 FOREIGN KEY (peer_ep_group_id) REFERENCES vpn_endpoint_groups (id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS ipsecpeercidrs (
                cidr VARCHAR(64) NOT NULL,
                ipsec_site_connection_id VARCHAR(36) NOT NULL,
                PRIMARY KEY (cidr, ipsec_site_connection_id),
                KEY ipsec_site_connection_id (ipsec_site_connection_id),
                CONSTRAINT ipsecpeercidrs_ibfk_1 FOREIGN KEY (ipsec_site_connection_id) REFERENCES ipsec_site_connections (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS vpn_ext_gws (
                project_id VARCHAR(255) DEFAULT NULL,
                id VARCHAR(36) NOT NULL,
                router_id VARCHAR(36) NOT NULL,
                status VARCHAR(16) NOT NULL,
                gw_port_id VARCHAR(36) DEFAULT NULL,
                transit_port_id VARCHAR(36) DEFAULT NULL,
                transit_network_id VARCHAR(36) DEFAULT NULL,
                transit_subnet_id VARCHAR(36) DEFAULT NULL,
                PRIMARY KEY (id),
                UNIQUE KEY uniq_vpn_ext_gws0router_id (router_id),
                KEY ix_vpn_ext_gws_project_id (project_id),
                KEY gw_port_id (gw_port_id),
                KEY transit_port_id (transit_port_id),
                KEY transit_network_id (transit_network_id),
                KEY transit_subnet_id (transit_subnet_id),
                CONSTRAINT vpn_ext_gws_ibfk_1 FOREIGN KEY (router_id) REFERENCES routers (id),
                CONSTRAINT vpn_ext_gws_ibfk_2 FOREIGN KEY (gw_port_id) REFERENCES ports (id) ON DELETE SET NULL,
                CONSTRAINT vpn_ext_gws_ibfk_3 FOREIGN KEY (transit_port_id) REFERENCES ports (id) ON DELETE SET NULL,
                CONSTRAINT vpn_ext_gws_ibfk_4 FOREIGN KEY (transit_network_id) REFERENCES networks (id) ON DELETE SET NULL,
                CONSTRAINT vpn_ext_gws_ibfk_5 FOREIGN KEY (transit_subnet_id) REFERENCES subnets (id) ON DELETE SET NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
            "CREATE TABLE IF NOT EXISTS routervpnagentbindings (
                router_id VARCHAR(36) NOT NULL,
                vpn_agent_id VARCHAR(36) NOT NULL,
                PRIMARY KEY (router_id, vpn_agent_id),
                UNIQUE KEY uniq_routervpnagentbindings0router_id (router_id),
                CONSTRAINT routervpnagentbindings_ibfk_1 FOREIGN KEY (router_id) REFERENCES routers (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
        ];
        for ddl in extra_ddls {
            sqlx::query(ddl).execute(&mut *conn).await?;
        }
        for rev in ["5c85685d616d", "c7f8d9e0f1a2"] {
            sqlx::query("INSERT IGNORE INTO alembic_version (version_num) VALUES (?)")
                .bind(rev)
                .execute(&mut *conn)
                .await?;
        }
        sqlx::query("INSERT IGNORE INTO alembic_version_vpnaas (version_num) VALUES ('efd47baa4a68')")
            .execute(&mut *conn)
            .await?;
        sqlx::query("SET FOREIGN_KEY_CHECKS = 1")
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    pub async fn db_versions(&self) -> Result<Vec<String>, DbError> {
        let rows = sqlx::query("SELECT version_num FROM alembic_version ORDER BY version_num")
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(r.try_get("version_num")?);
        }
        Ok(out)
    }

    /// Upsert and list ML2 tunnel endpoints (`tunnel_sync` RPC).
    pub async fn rpc_tunnel_sync(
        &self,
        tunnel_ip: &str,
        tunnel_type: &str,
        host: Option<&str>,
    ) -> Result<Vec<serde_json::Value>, DbError> {
        let _ = sqlx::query(
            "CREATE TABLE IF NOT EXISTS ml2_tunnel_endpoints (
                ip_address VARCHAR(64) NOT NULL,
                id INT(11) NOT NULL AUTO_INCREMENT,
                host VARCHAR(255) DEFAULT NULL,
                tunnel_type VARCHAR(32) NOT NULL DEFAULT 'geneve',
                PRIMARY KEY (id),
                UNIQUE KEY uniq_ml2_tunnel_endpoints0ip_ts (ip_address, tunnel_type)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
        )
        .execute(&self.pool)
        .await;
        if !tunnel_ip.trim().is_empty() {
            sqlx::query(
                "INSERT INTO ml2_tunnel_endpoints (ip_address, host, tunnel_type)
                 VALUES (?, ?, ?)
                 ON DUPLICATE KEY UPDATE host = COALESCE(VALUES(host), host)",
            )
            .bind(tunnel_ip.trim())
            .bind(host)
            .bind(tunnel_type)
            .execute(&self.pool)
            .await?;
        }
        let rows = sqlx::query(
            "SELECT id, ip_address, host, tunnel_type FROM ml2_tunnel_endpoints WHERE tunnel_type = ? ORDER BY id",
        )
        .bind(tunnel_type)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(serde_json::json!({
                "id": r.try_get::<i32, _>("id")?,
                "ip_address": r.try_get::<String, _>("ip_address")?,
                "host": r.try_get::<Option<String>, _>("host")?,
                "tunnel_type": r.try_get::<String, _>("tunnel_type")?,
            }));
        }
        Ok(out)
    }
}
