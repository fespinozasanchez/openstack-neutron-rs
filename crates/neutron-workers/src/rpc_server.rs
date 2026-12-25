//! `neutron-rpc-server-rs` dispatcher implementing:
//! - `Ml2 RpcCallbacks` (`q-plugin`)
//! - `AgentExtRpcCallback` (`q-reports-plugin`)
//! - `IPsecVpnOvnDriverCallBack` (`ovn-vpnaas` agent RPCs)

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use neutron_db::NeutronStore;
use neutron_rpc::{DecodedOsloEnvelope, QueueBinding, RpcDispatcher, RpcError};
use serde_json::{Value, json};
use tracing::debug;

pub const Q_PLUGIN_TOPIC: &str = "q-plugin";
pub const Q_REPORTS_TOPIC: &str = "q-reports-plugin";

#[async_trait]
pub trait NeutronRpcBackend: Send + Sync {
    async fn get_device_details(&self, device_id: &str) -> Result<Option<Value>, String>;
    async fn update_port_status(&self, device_id: &str, status: &str) -> Result<bool, String>;
    async fn get_network_details(&self, network_id: &str) -> Result<Option<Value>, String>;
    async fn get_subnet_info(&self, subnet_id: &str) -> Result<Option<Value>, String>;
    async fn get_ports_by_vnic_type_and_host(
        &self,
        vnic_type: &str,
        host: &str,
    ) -> Result<Vec<Value>, String>;
    async fn get_vpn_transit_network_details(
        &self,
        router_id: &str,
    ) -> Result<Option<Value>, String>;
    async fn report_agent_state(&self, agent_state: &Value) -> Result<bool, String>;
    async fn list_agents(&self) -> Result<Vec<Value>, String>;
    async fn delete_agent(&self, agent_id: &str) -> Result<bool, String>;
}

pub struct StoreRpcBackend {
    store: Arc<NeutronStore>,
}

impl StoreRpcBackend {
    pub fn new(store: Arc<NeutronStore>) -> Self {
        Self { store }
    }
}

#[async_trait]
impl NeutronRpcBackend for StoreRpcBackend {
    async fn get_device_details(&self, device_id: &str) -> Result<Option<Value>, String> {
        self.store
            .rpc_get_device_details(device_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn update_port_status(&self, device_id: &str, status: &str) -> Result<bool, String> {
        self.store
            .rpc_update_port_status(device_id, status)
            .await
            .map_err(|e| e.to_string())
    }

    async fn get_network_details(&self, network_id: &str) -> Result<Option<Value>, String> {
        match self.store.get_network(network_id).await {
            Ok(net) => serde_json::to_value(net).map(Some).map_err(|e| e.to_string()),
            Err(neutron_db::DbError::NotFound(_)) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn get_subnet_info(&self, subnet_id: &str) -> Result<Option<Value>, String> {
        match self.store.get_subnet(subnet_id).await {
            Ok(sub) => serde_json::to_value(sub).map(Some).map_err(|e| e.to_string()),
            Err(neutron_db::DbError::NotFound(_)) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn get_ports_by_vnic_type_and_host(
        &self,
        vnic_type: &str,
        host: &str,
    ) -> Result<Vec<Value>, String> {
        self.store
            .rpc_get_ports_by_vnic_type_and_host(vnic_type, host)
            .await
            .map_err(|e| e.to_string())
    }

    async fn get_vpn_transit_network_details(
        &self,
        router_id: &str,
    ) -> Result<Option<Value>, String> {
        self.store
            .rpc_get_vpn_transit_network_details(router_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn report_agent_state(&self, agent_state: &Value) -> Result<bool, String> {
        let obj = agent_state
            .get("agent_state")
            .unwrap_or(agent_state);
        let agent_type = obj
            .get("agent_type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing agent_state.agent_type".to_string())?;
        let binary = obj
            .get("binary")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let topic = obj
            .get("topic")
            .and_then(|v| v.as_str())
            .unwrap_or("N/A");
        let host = obj
            .get("host")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing agent_state.host".to_string())?;
        let az = obj.get("availability_zone").and_then(|v| v.as_str());
        let configs = obj.get("configurations").cloned().unwrap_or_else(|| json!({}));
        let rv = obj.get("resource_versions");
        let load = obj
            .get("load")
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32;

        self.store
            .upsert_agent_state(agent_type, binary, topic, host, az, &configs, rv, load)
            .await
            .map_err(|e| e.to_string())
    }

    async fn list_agents(&self) -> Result<Vec<Value>, String> {
        let rows = self
            .store
            .list_agent_records()
            .await
            .map_err(|e| e.to_string())?;
        rows.into_iter()
            .map(|r| serde_json::to_value(r).map_err(|e| e.to_string()))
            .collect()
    }

    async fn delete_agent(&self, agent_id: &str) -> Result<bool, String> {
        self.store
            .delete_agent_record(agent_id)
            .await
            .map_err(|e| e.to_string())
    }
}

pub fn build_neutron_rpc_bindings(exchange: &str, host: &str) -> Vec<QueueBinding> {
    vec![
        QueueBinding {
            queue_name: Q_PLUGIN_TOPIC.to_string(),
            exchange: exchange.to_string(),
            routing_key: Q_PLUGIN_TOPIC.to_string(),
            is_fanout: false,
        },
        QueueBinding {
            queue_name: format!("{Q_PLUGIN_TOPIC}.{host}"),
            exchange: exchange.to_string(),
            routing_key: format!("{Q_PLUGIN_TOPIC}.{host}"),
            is_fanout: false,
        },
        QueueBinding {
            queue_name: format!("{Q_PLUGIN_TOPIC}_fanout"),
            exchange: format!("{Q_PLUGIN_TOPIC}_fanout"),
            routing_key: Q_PLUGIN_TOPIC.to_string(),
            is_fanout: true,
        },
        QueueBinding {
            queue_name: Q_REPORTS_TOPIC.to_string(),
            exchange: exchange.to_string(),
            routing_key: Q_REPORTS_TOPIC.to_string(),
            is_fanout: false,
        },
        QueueBinding {
            queue_name: format!("{Q_REPORTS_TOPIC}.{host}"),
            exchange: exchange.to_string(),
            routing_key: format!("{Q_REPORTS_TOPIC}.{host}"),
            is_fanout: false,
        },
        QueueBinding {
            queue_name: format!("{Q_REPORTS_TOPIC}_fanout"),
            exchange: format!("{Q_REPORTS_TOPIC}_fanout"),
            routing_key: Q_REPORTS_TOPIC.to_string(),
            is_fanout: true,
        },
    ]
}

pub struct Ml2RpcDispatcher {
    backend: Arc<dyn NeutronRpcBackend>,
    pub calls_total: AtomicU64,
    pub errors_total: AtomicU64,
}

impl Ml2RpcDispatcher {
    pub fn new(backend: Arc<dyn NeutronRpcBackend>) -> Self {
        Self {
            backend,
            calls_total: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
        }
    }

    async fn handle_inner(&self, env: &DecodedOsloEnvelope) -> Result<Value, RpcError> {
        let args = &env.args;
        match env.method.as_str() {
            "report_state" => {
                let agent_state = args.get("agent_state").ok_or_else(|| {
                    RpcError::InvalidArgs("report_state requires agent_state".into())
                })?;
                let _ = self
                    .backend
                    .report_agent_state(agent_state)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(json!(null))
            }
            "get_agents" => {
                let agents = self.backend.list_agents().await.map_err(RpcError::Handler)?;
                Ok(Value::Array(agents))
            }
            "delete_agent" => {
                let id = args
                    .get("id")
                    .or_else(|| args.get("agent_id"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| RpcError::InvalidArgs("delete_agent requires id".into()))?;
                let deleted = self
                    .backend
                    .delete_agent(id)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(json!(deleted))
            }
            "has_alive_neutron_server" => Ok(json!(true)),
            "get_device_details" => {
                let device = args
                    .get("device")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| RpcError::InvalidArgs("get_device_details requires device".into()))?;
                let details = self
                    .backend
                    .get_device_details(device)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(details.unwrap_or_else(|| json!({ "device": device })))
            }
            "get_devices_details_list" => {
                let devices = args
                    .get("devices")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| {
                        RpcError::InvalidArgs("get_devices_details_list requires devices array".into())
                    })?;
                let mut out = Vec::with_capacity(devices.len());
                for d in devices {
                    if let Some(dev_id) = d.as_str() {
                        let details = self
                            .backend
                            .get_device_details(dev_id)
                            .await
                            .map_err(RpcError::Handler)?;
                        out.push(details.unwrap_or_else(|| json!({ "device": dev_id })));
                    }
                }
                Ok(Value::Array(out))
            }
            "get_devices_details_list_and_failed_devices" => {
                let devices = args
                    .get("devices")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| {
                        RpcError::InvalidArgs(
                            "get_devices_details_list_and_failed_devices requires devices array".into(),
                        )
                    })?;
                let mut details_list = Vec::with_capacity(devices.len());
                let mut failed = Vec::new();
                for d in devices {
                    if let Some(dev_id) = d.as_str() {
                        match self.backend.get_device_details(dev_id).await {
                            Ok(Some(det)) => details_list.push(det),
                            Ok(None) => details_list.push(json!({ "device": dev_id })),
                            Err(_) => failed.push(json!(dev_id)),
                        }
                    }
                }
                Ok(json!({
                    "devices": details_list,
                    "failed_devices": failed,
                }))
            }
            "get_network_details" => {
                let net_id = args
                    .get("network_id")
                    .or_else(|| args.get("device"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        RpcError::InvalidArgs("get_network_details requires network_id".into())
                    })?;
                let net = self
                    .backend
                    .get_network_details(net_id)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(net.unwrap_or(Value::Null))
            }
            "get_ports_by_vnic_type_and_host" => {
                let vnic_type = args
                    .get("vnic_type")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        RpcError::InvalidArgs("requires vnic_type".into())
                    })?;
                let host = args
                    .get("host")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| RpcError::InvalidArgs("requires host".into()))?;
                let ports = self
                    .backend
                    .get_ports_by_vnic_type_and_host(vnic_type, host)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(Value::Array(ports))
            }
            "update_device_up" | "update_port_status_to_active" => {
                let device = args
                    .get("device")
                    .or_else(|| args.get("port_id"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| RpcError::InvalidArgs("requires device/port_id".into()))?;
                let _ = self
                    .backend
                    .update_port_status(device, "ACTIVE")
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(json!(null))
            }
            "update_device_down" => {
                let device = args
                    .get("device")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| RpcError::InvalidArgs("update_device_down requires device".into()))?;
                let _ = self
                    .backend
                    .update_port_status(device, "DOWN")
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(json!({ "device": device, "exists": true }))
            }
            "update_device_list" => {
                let mut up_ok = Vec::new();
                let mut up_fail = Vec::new();
                if let Some(ups) = args.get("devices_up").and_then(|v| v.as_array()) {
                    for d in ups {
                        if let Some(id) = d.as_str() {
                            match self.backend.update_port_status(id, "ACTIVE").await {
                                Ok(_) => up_ok.push(json!(id)),
                                Err(_) => up_fail.push(json!(id)),
                            }
                        }
                    }
                }
                let mut down_ok = Vec::new();
                let mut down_fail = Vec::new();
                if let Some(downs) = args.get("devices_down").and_then(|v| v.as_array()) {
                    for d in downs {
                        if let Some(id) = d.as_str() {
                            match self.backend.update_port_status(id, "DOWN").await {
                                Ok(_) => down_ok.push(json!(id)),
                                Err(_) => down_fail.push(json!(id)),
                            }
                        }
                    }
                }
                Ok(json!({
                    "devices_up": up_ok,
                    "failed_devices_up": up_fail,
                    "devices_down": down_ok,
                    "failed_devices_down": down_fail,
                }))
            }
            "tunnel_sync" => {
                let tunnel_ip = args
                    .get("tunnel_ip")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let tunnel_type = args
                    .get("tunnel_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("geneve");
                Ok(json!({
                    "tunnels": [{
                        "ip_address": tunnel_ip,
                        "tunnel_type": tunnel_type,
                    }]
                }))
            }
            "notify_l2pop_port_wiring" => Ok(json!(null)),
            "get_subnet_info" => {
                let subnet_id = args
                    .get("subnet_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| RpcError::InvalidArgs("get_subnet_info requires subnet_id".into()))?;
                let info = self
                    .backend
                    .get_subnet_info(subnet_id)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(info.unwrap_or(Value::Null))
            }
            "get_vpn_transit_network_details" => {
                let router_id = args
                    .get("router_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        RpcError::InvalidArgs("get_vpn_transit_network_details requires router_id".into())
                    })?;
                let details = self
                    .backend
                    .get_vpn_transit_network_details(router_id)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(details.unwrap_or(Value::Null))
            }
            other => Err(RpcError::UnknownMethod(other.to_string())),
        }
    }
}

#[async_trait]
impl RpcDispatcher for Ml2RpcDispatcher {
    async fn dispatch(&self, topic: &str, env: &DecodedOsloEnvelope) -> Result<Value, RpcError> {
        self.calls_total.fetch_add(1, Ordering::Relaxed);
        debug!(
            topic = %topic,
            method = %env.method,
            request_id = %env.context_request_id,
            "Dispatching Neutron RPC call"
        );
        let res = self.handle_inner(env).await;
        if res.is_err() {
            self.errors_total.fetch_add(1, Ordering::Relaxed);
        }
        res
    }
}
