use crate::error::ApiError;
use crate::ml2::MechanismDriverRegistry;
use neutron_auth::TokenValidator;
use neutron_config::NeutronConfig;
use neutron_db::NeutronStore;
use neutron_ovn::OvnBackend;
use neutron_policy::PolicyEnforcer;
use neutron_rpc::{NoopRpcNotifier, RpcNotifier};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

#[derive(Default)]
pub struct Metrics {
    pub requests: AtomicU64,
    pub auth_failures: AtomicU64,
    pub ovn_syncs: AtomicU64,
}

impl Metrics {
    pub fn inc_req(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_auth_failure(&self) {
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_ovn(&self) {
        self.ovn_syncs.fetch_add(1, Ordering::Relaxed);
    }
}

pub struct AppState {
    pub cfg: NeutronConfig,
    pub db: Option<NeutronStore>,
    pub validator: Arc<dyn TokenValidator>,
    pub policy: PolicyEnforcer,
    pub ovn: Arc<dyn OvnBackend>,
    pub rpc: Arc<dyn RpcNotifier>,
    pub ml2: MechanismDriverRegistry,
    pub metrics: Metrics,
}

pub type SharedState = Arc<AppState>;

impl AppState {
    pub fn new(
        cfg: NeutronConfig,
        db: Option<NeutronStore>,
        validator: Arc<dyn TokenValidator>,
        policy: PolicyEnforcer,
        ovn: Arc<dyn OvnBackend>,
    ) -> SharedState {
        Self::new_with_rpc(cfg, db, validator, policy, ovn, Arc::new(NoopRpcNotifier))
    }

    pub fn new_with_rpc(
        cfg: NeutronConfig,
        db: Option<NeutronStore>,
        validator: Arc<dyn TokenValidator>,
        policy: PolicyEnforcer,
        ovn: Arc<dyn OvnBackend>,
        rpc: Arc<dyn RpcNotifier>,
    ) -> SharedState {
        let ml2 = MechanismDriverRegistry::from_names(&cfg.mechanism_drivers);
        Arc::new(Self {
            cfg,
            db,
            validator,
            policy,
            ovn,
            rpc,
            ml2,
            metrics: Metrics::default(),
        })
    }

    pub fn db(&self) -> Result<&NeutronStore, ApiError> {
        self.db
            .as_ref()
            .ok_or_else(|| ApiError::internal("Database backend not configured"))
    }
}
