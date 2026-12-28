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
}
