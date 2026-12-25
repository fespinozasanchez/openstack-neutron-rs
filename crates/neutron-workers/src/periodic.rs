//! `neutron-periodic-worker-rs` implementing Neutron's active periodic workers:
//! 1. `AgentSchedulerDbMixin` — dead/stale agent heartbeat audit
//! 2. `DbQuotaNoLockDriver` — expired quota reservation cleanup
//! 3. `L3_NAT_dbonly_mixin` — router & floating IP status audit

use std::sync::Arc;

use async_trait::async_trait;
use neutron_db::NeutronStore;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeriodicReport {
    pub stale_agents_count: usize,
    pub stale_agent_hosts: Vec<String>,
    pub expired_reservations_removed: u64,
    pub routers_checked: usize,
    pub error_routers: Vec<String>,
    pub floatingips_checked: usize,
    pub error_floatingips: Vec<String>,
}

#[async_trait]
pub trait PeriodicBackend: Send + Sync {
    async fn list_stale_agent_hosts(&self, down_time_secs: i64) -> Result<Vec<String>, String>;
    async fn cleanup_expired_reservations(&self) -> Result<u64, String>;
    async fn list_router_statuses(&self) -> Result<Vec<(String, String)>, String>;
    async fn list_floatingip_statuses(&self) -> Result<Vec<(String, String)>, String>;
}

pub struct StorePeriodicBackend {
    store: Arc<NeutronStore>,
}

impl StorePeriodicBackend {
    pub fn new(store: Arc<NeutronStore>) -> Self {
        Self { store }
    }
}

#[async_trait]
impl PeriodicBackend for StorePeriodicBackend {
    async fn list_stale_agent_hosts(&self, down_time_secs: i64) -> Result<Vec<String>, String> {
        let stale = self
            .store
            .list_stale_agents(down_time_secs)
            .await
            .map_err(|e| e.to_string())?;
        Ok(stale
            .into_iter()
            .map(|a| format!("{}:{}", a.agent_type, a.host))
            .collect())
    }

    async fn cleanup_expired_reservations(&self) -> Result<u64, String> {
        self.store
            .cleanup_expired_quota_reservations()
            .await
            .map_err(|e| e.to_string())
    }

    async fn list_router_statuses(&self) -> Result<Vec<(String, String)>, String> {
        self.store
            .list_router_id_and_status()
            .await
            .map_err(|e| e.to_string())
    }

    async fn list_floatingip_statuses(&self) -> Result<Vec<(String, String)>, String> {
        self.store
            .list_floatingip_id_and_status()
            .await
            .map_err(|e| e.to_string())
    }
}

pub async fn run_periodic_cycle(
    backend: &dyn PeriodicBackend,
    agent_down_time_secs: i64,
) -> Result<PeriodicReport, String> {
    let stale_agent_hosts = backend.list_stale_agent_hosts(agent_down_time_secs).await?;
    let expired_reservations_removed = backend.cleanup_expired_reservations().await?;
    let routers = backend.list_router_statuses().await?;
    let fips = backend.list_floatingip_statuses().await?;

    let error_routers: Vec<String> = routers
        .iter()
        .filter(|(_, s)| s.eq_ignore_ascii_case("ERROR"))
        .map(|(id, _)| id.clone())
        .collect();
    let error_floatingips: Vec<String> = fips
        .iter()
        .filter(|(_, s)| s.eq_ignore_ascii_case("ERROR"))
        .map(|(id, _)| id.clone())
        .collect();

    if !stale_agent_hosts.is_empty() {
        warn!(
            count = stale_agent_hosts.len(),
            agents = ?stale_agent_hosts,
            "Detected stale Neutron agents beyond agent_down_time"
        );
    }
    if expired_reservations_removed > 0 {
        info!(
            removed = expired_reservations_removed,
            "Cleaned up expired Neutron quota reservations"
        );
    }
    if !error_routers.is_empty() || !error_floatingips.is_empty() {
        warn!(
            error_routers = error_routers.len(),
            error_floatingips = error_floatingips.len(),
            "Detected Neutron L3 resources in ERROR state"
        );
    }

    Ok(PeriodicReport {
        stale_agents_count: stale_agent_hosts.len(),
        stale_agent_hosts,
        expired_reservations_removed,
        routers_checked: routers.len(),
        error_routers,
        floatingips_checked: fips.len(),
        error_floatingips,
    })
}
