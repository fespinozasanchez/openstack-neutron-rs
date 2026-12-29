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
pub const Q_DHCP_PLUGIN_TOPIC: &str = "q-dhcp-plugin";
pub const Q_L3_PLUGIN_TOPIC: &str = "q-l3-plugin";
pub const IPSEC_DRIVER_TOPIC: &str = "ipsec_driver";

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
    // q-dhcp-plugin
    async fn get_active_networks(&self, host: Option<&str>) -> Result<Vec<Value>, String>;
    async fn get_network_info(
        &self,
        network_id: &str,
        enable_dhcp: Option<bool>,
    ) -> Result<Option<Value>, String>;
    async fn create_dhcp_port(
        &self,
        host: &str,
        port_req: &Value,
    ) -> Result<Option<Value>, String>;
    async fn update_dhcp_port(
        &self,
        host: &str,
        port_id: &str,
        port_req: &Value,
    ) -> Result<Option<Value>, String>;
    async fn release_dhcp_port(&self, network_id: &str, device_id: &str) -> Result<u64, String>;
    // q-l3-plugin
    async fn get_router_ids(&self, host: Option<&str>) -> Result<Vec<String>, String>;
    async fn sync_routers(&self, router_ids: Option<&[String]>) -> Result<Vec<Value>, String>;
    async fn update_floatingip_statuses(
        &self,
        router_id: &str,
        statuses: &[(String, String)],
    ) -> Result<usize, String>;
    async fn get_service_plugin_list(&self) -> Result<Vec<String>, String>;
    async fn get_external_network_id(&self) -> Result<Option<String>, String>;
    // ipsec_driver (VPNaaS)
    async fn get_vpn_services_on_host(&self, host: &str) -> Result<Vec<Value>, String>;
    async fn update_vpn_status(&self, status_list: &[Value]) -> Result<usize, String>;
    // ML2 tunnel_sync
    async fn tunnel_sync(
        &self,
        tunnel_ip: &str,
        tunnel_type: &str,
        _host: Option<&str>,
    ) -> Result<Value, String> {
        Ok(json!({
            "tunnels": [{
                "ip_address": tunnel_ip,
                "tunnel_type": tunnel_type,
            }]
        }))
    }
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

    async fn get_active_networks(&self, host: Option<&str>) -> Result<Vec<Value>, String> {
        self.store
            .rpc_get_active_networks(host)
            .await
            .map_err(|e| e.to_string())
    }

    async fn get_network_info(
        &self,
        network_id: &str,
        enable_dhcp: Option<bool>,
    ) -> Result<Option<Value>, String> {
        self.store
            .rpc_get_network_info(network_id, enable_dhcp)
            .await
            .map_err(|e| e.to_string())
    }

    async fn create_dhcp_port(
        &self,
        host: &str,
        port_req: &Value,
    ) -> Result<Option<Value>, String> {
        self.store
            .rpc_create_dhcp_port(host, port_req)
            .await
            .map_err(|e| e.to_string())
    }

    async fn update_dhcp_port(
        &self,
        host: &str,
        port_id: &str,
        port_req: &Value,
    ) -> Result<Option<Value>, String> {
        let old_port = match self.store.get_port(port_id).await {
            Ok(p) => p,
            Err(neutron_db::DbError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let req = port_req.get("port").unwrap_or(port_req);
        let network_id = req["network_id"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&old_port.network_id);
        if !crate::rpc_helpers::is_valid_dhcp_device_id(&old_port.device_id, network_id, host) {
            tracing::warn!(
                host = %host,
                port_id = %port_id,
                network_id = %network_id,
                device_id = %old_port.device_id,
                "Refusing update_dhcp_port for port with invalid DHCP device_id"
            );
            return Ok(None);
        }
        self.store
            .rpc_update_dhcp_port(host, port_id, port_req)
            .await
            .map_err(|e| e.to_string())
    }

    async fn release_dhcp_port(&self, network_id: &str, device_id: &str) -> Result<u64, String> {
        self.store
            .rpc_release_dhcp_port(network_id, device_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn get_router_ids(&self, host: Option<&str>) -> Result<Vec<String>, String> {
        self.store
            .rpc_get_router_ids(host)
            .await
            .map_err(|e| e.to_string())
    }

    async fn sync_routers(&self, router_ids: Option<&[String]>) -> Result<Vec<Value>, String> {
        self.store
            .rpc_sync_routers(router_ids)
            .await
            .map_err(|e| e.to_string())
    }

    async fn update_floatingip_statuses(
        &self,
        router_id: &str,
        statuses: &[(String, String)],
    ) -> Result<usize, String> {
        self.store
            .rpc_update_floatingip_statuses(router_id, statuses)
            .await
            .map_err(|e| e.to_string())
    }

    async fn get_service_plugin_list(&self) -> Result<Vec<String>, String> {
        Ok(crate::rpc_helpers::build_service_plugin_list(true, true, true, true, true)
            .into_iter()
            .map(String::from)
            .collect())
    }

    async fn get_external_network_id(&self) -> Result<Option<String>, String> {
        self.store
            .rpc_get_external_network_id()
            .await
            .map_err(|e| e.to_string())
    }

    async fn get_vpn_services_on_host(&self, host: &str) -> Result<Vec<Value>, String> {
        self.store
            .rpc_get_vpn_services_on_host(host)
            .await
            .map_err(|e| e.to_string())
    }

    async fn update_vpn_status(&self, status_list: &[Value]) -> Result<usize, String> {
        self.store
            .rpc_update_vpn_status(status_list)
            .await
            .map_err(|e| e.to_string())
    }

    async fn tunnel_sync(
        &self,
        tunnel_ip: &str,
        tunnel_type: &str,
        host: Option<&str>,
    ) -> Result<Value, String> {
        let tunnels = self
            .store
            .rpc_tunnel_sync(tunnel_ip, tunnel_type, host)
            .await
            .map_err(|e| e.to_string())?;
        Ok(json!({ "tunnels": tunnels }))
    }
}

pub fn build_neutron_rpc_bindings(exchange: &str, host: &str) -> Vec<QueueBinding> {
    let topics = [
        Q_PLUGIN_TOPIC,
        Q_REPORTS_TOPIC,
        Q_DHCP_PLUGIN_TOPIC,
        Q_L3_PLUGIN_TOPIC,
        IPSEC_DRIVER_TOPIC,
    ];
    let mut bindings = Vec::with_capacity(topics.len() * 3);
    for topic in topics {
        bindings.push(QueueBinding {
            queue_name: topic.to_string(),
            exchange: exchange.to_string(),
            routing_key: topic.to_string(),
            is_fanout: false,
        });
        bindings.push(QueueBinding {
            queue_name: format!("{topic}.{host}"),
            exchange: exchange.to_string(),
            routing_key: format!("{topic}.{host}"),
            is_fanout: false,
        });
        bindings.push(QueueBinding {
            queue_name: format!("{topic}_fanout"),
            exchange: format!("{topic}_fanout"),
            routing_key: topic.to_string(),
            is_fanout: true,
        });
    }
    bindings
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
            "has_alive_neutron_server" => {
                // Check DB connectivity matching neutron/db/agents_db.py:501-515.
                let alive = self.backend.list_agents().await.is_ok();
                Ok(json!(alive))
            }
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
                // Exact 1:1 with neutron/agent/rpc.py:166-168: L2 agent sends 'network'.
                let net_id = args
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        RpcError::InvalidArgs("get_network_details requires 'network'".into())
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
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| RpcError::InvalidArgs("update_device_up requires device".into()))?;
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
                let exists = self
                    .backend
                    .update_port_status(device, "DOWN")
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(json!({ "device": device, "exists": exists }))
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
                                Ok(exists) => {
                                    down_ok.push(json!({ "device": id, "exists": exists }))
                                }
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
                let host = args.get("host").and_then(|v| v.as_str());
                self.backend
                    .tunnel_sync(tunnel_ip, tunnel_type, host)
                    .await
                    .map_err(RpcError::Handler)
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
            // --- q-dhcp-plugin ---
            "get_active_networks" => {
                let host = args.get("host").and_then(Value::as_str);
                let nets = self
                    .backend
                    .get_active_networks(host)
                    .await
                    .map_err(RpcError::Handler)?;
                let ids: Vec<Value> = nets
                    .into_iter()
                    .filter_map(|n| n.get("id").cloned())
                    .collect();
                Ok(Value::Array(ids))
            }
            "get_active_networks_info" => {
                let host = args.get("host").and_then(Value::as_str);
                let enable_dhcp = if args
                    .get("enable_dhcp_filter")
                    .and_then(Value::as_bool)
                    .unwrap_or(true)
                {
                    Some(true)
                } else {
                    None
                };
                let nets = self
                    .backend
                    .get_active_networks(host)
                    .await
                    .map_err(RpcError::Handler)?;
                let mut out = Vec::with_capacity(nets.len());
                for net in nets {
                    if let Some(net_id) = net.get("id").and_then(Value::as_str) {
                        if let Some(info) = self
                            .backend
                            .get_network_info(net_id, enable_dhcp)
                            .await
                            .map_err(RpcError::Handler)?
                        {
                            out.push(info);
                        }
                    }
                }
                Ok(Value::Array(out))
            }
            "get_network_info" => {
                let net_id = args
                    .get("network_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::InvalidArgs("get_network_info requires network_id".into())
                    })?;
                let enable_dhcp = match args.get("enable_dhcp") {
                    Some(Value::Null) => None,
                    Some(Value::Bool(b)) => Some(*b),
                    None => Some(true),
                    Some(_) => {
                        return Err(RpcError::InvalidArgs(
                            "get_network_info enable_dhcp must be bool or null".into(),
                        ));
                    }
                };
                let info = self
                    .backend
                    .get_network_info(net_id, enable_dhcp)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(info.unwrap_or(Value::Null))
            }
            "create_dhcp_port" => {
                let host = args
                    .get("host")
                    .and_then(Value::as_str)
                    .ok_or_else(|| RpcError::InvalidArgs("create_dhcp_port requires host".into()))?;
                let port = args
                    .get("port")
                    .ok_or_else(|| RpcError::InvalidArgs("create_dhcp_port requires port".into()))?;
                let created = self
                    .backend
                    .create_dhcp_port(host, port)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(created.unwrap_or(Value::Null))
            }
            "update_dhcp_port" => {
                let host = args
                    .get("host")
                    .and_then(Value::as_str)
                    .ok_or_else(|| RpcError::InvalidArgs("update_dhcp_port requires host".into()))?;
                let port_id = args
                    .get("port_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::InvalidArgs("update_dhcp_port requires port_id".into())
                    })?;
                let port = args
                    .get("port")
                    .ok_or_else(|| RpcError::InvalidArgs("update_dhcp_port requires port".into()))?;
                let updated = self
                    .backend
                    .update_dhcp_port(host, port_id, port)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(updated.unwrap_or(Value::Null))
            }
            "release_dhcp_port" => {
                let network_id = args
                    .get("network_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::InvalidArgs("release_dhcp_port requires network_id".into())
                    })?;
                let device_id = args
                    .get("device_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::InvalidArgs("release_dhcp_port requires device_id".into())
                    })?;
                let _ = self
                    .backend
                    .release_dhcp_port(network_id, device_id)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(json!(null))
            }
            // --- q-l3-plugin ---
            "get_router_ids" => {
                let host = args.get("host").and_then(Value::as_str);
                let ids = self
                    .backend
                    .get_router_ids(host)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(json!(ids))
            }
            "sync_routers" => {
                let router_ids: Option<Vec<String>> = match args.get("router_ids") {
                    Some(Value::Array(arr)) => Some(
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(String::from)
                            .collect(),
                    ),
                    Some(Value::Null) | None => None,
                    Some(_) => {
                        return Err(RpcError::InvalidArgs(
                            "sync_routers router_ids must be an array or null".into(),
                        ));
                    }
                };
                let routers = self
                    .backend
                    .sync_routers(router_ids.as_deref())
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(Value::Array(routers))
            }
            "update_floatingip_statuses" => {
                let router_id = args
                    .get("router_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::InvalidArgs(
                            "update_floatingip_statuses requires router_id".into(),
                        )
                    })?;
                let fip_statuses_val = args.get("fip_statuses").ok_or_else(|| {
                    RpcError::InvalidArgs(
                        "update_floatingip_statuses requires fip_statuses".into(),
                    )
                })?;
                let statuses = crate::rpc_helpers::parse_fip_statuses(fip_statuses_val)
                    .map_err(RpcError::InvalidArgs)?;
                let _ = self
                    .backend
                    .update_floatingip_statuses(router_id, &statuses)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(json!(null))
            }
            "get_service_plugin_list" => {
                let plugins = self
                    .backend
                    .get_service_plugin_list()
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(json!(plugins))
            }
            "get_external_network_id" => {
                let ext_id = self
                    .backend
                    .get_external_network_id()
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(ext_id.map(Value::String).unwrap_or(Value::Null))
            }
            "get_vpn_services_on_host" => {
                let host = args.get("host").and_then(Value::as_str).unwrap_or_default();
                let svcs = self
                    .backend
                    .get_vpn_services_on_host(host)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(Value::Array(svcs))
            }
            "update_status" => {
                let status_list = args
                    .get("status")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let _ = self
                    .backend
                    .update_vpn_status(&status_list)
                    .await
                    .map_err(RpcError::Handler)?;
                Ok(json!(null))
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
