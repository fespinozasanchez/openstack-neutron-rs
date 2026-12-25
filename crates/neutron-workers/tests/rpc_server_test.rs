use std::sync::{Arc, Mutex};
use std::sync::atomic::Ordering;

use async_trait::async_trait;
use neutron_rpc::{DecodedOsloEnvelope, RpcDispatcher};
use neutron_workers::{Ml2RpcDispatcher, NeutronRpcBackend, build_neutron_rpc_bindings};
use serde_json::{Value, json};

#[derive(Default)]
struct FakeRpcBackend {
    reported_states: Mutex<Vec<Value>>,
    port_updates: Mutex<Vec<(String, String)>>,
    fail_device: Option<String>,
}

#[async_trait]
impl NeutronRpcBackend for FakeRpcBackend {
    async fn get_device_details(&self, device_id: &str) -> Result<Option<Value>, String> {
        if self.fail_device.as_deref() == Some(device_id) {
            return Err("db error".into());
        }
        if device_id == "p-known" {
            Ok(Some(json!({ "device": device_id, "port_id": "p-known", "status": "DOWN" })))
        } else {
            Ok(None)
        }
    }

    async fn update_port_status(&self, device_id: &str, status: &str) -> Result<bool, String> {
        if self.fail_device.as_deref() == Some(device_id) {
            return Err("update failed".into());
        }
        self.port_updates
            .lock()
            .unwrap()
            .push((device_id.to_string(), status.to_string()));
        Ok(true)
    }

    async fn get_network_details(&self, network_id: &str) -> Result<Option<Value>, String> {
        Ok(Some(json!({ "id": network_id, "mtu": 1442 })))
    }

    async fn get_subnet_info(&self, subnet_id: &str) -> Result<Option<Value>, String> {
        if subnet_id == "s-1" {
            Ok(Some(json!({ "id": "s-1", "cidr": "10.0.0.0/24" })))
        } else {
            Ok(None)
        }
    }

    async fn get_ports_by_vnic_type_and_host(
        &self,
        vnic_type: &str,
        host: &str,
    ) -> Result<Vec<Value>, String> {
        Ok(vec![json!({ "binding:vnic_type": vnic_type, "binding:host_id": host })])
    }

    async fn get_vpn_transit_network_details(
        &self,
        router_id: &str,
    ) -> Result<Option<Value>, String> {
        Ok(Some(json!({ "router_id": router_id, "gw_port": { "id": "gw-1" } })))
    }

    async fn report_agent_state(&self, agent_state: &Value) -> Result<bool, String> {
        self.reported_states.lock().unwrap().push(agent_state.clone());
        Ok(true)
    }

    async fn list_agents(&self) -> Result<Vec<Value>, String> {
        Ok(vec![json!({ "host": "h1", "agent_type": "OVN Metadata agent" })])
    }

    async fn delete_agent(&self, agent_id: &str) -> Result<bool, String> {
        Ok(agent_id == "ag-1")
    }
}

fn env(method: &str, args: Value) -> DecodedOsloEnvelope {
    DecodedOsloEnvelope {
        method: method.to_string(),
        args,
        version: Some("1.0".into()),
        namespace: None,
        msg_id: Some("m1".into()),
        reply_q: Some("rq".into()),
        context_user_id: "u1".into(),
        context_project_id: "p1".into(),
        context_request_id: "req-1".into(),
        context_is_admin: true,
    }
}

#[test]
fn builds_all_six_neutron_rpc_bindings() {
    let bindings = build_neutron_rpc_bindings("neutron", "ctrl-1");
    assert_eq!(bindings.len(), 6);
    let names: Vec<&str> = bindings.iter().map(|b| b.queue_name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "q-plugin",
            "q-plugin.ctrl-1",
            "q-plugin_fanout",
            "q-reports-plugin",
            "q-reports-plugin.ctrl-1",
            "q-reports-plugin_fanout",
        ]
    );
    assert!(!bindings[0].is_fanout);
    assert!(bindings[2].is_fanout);
    assert!(bindings[5].is_fanout);
}

#[tokio::test]
async fn dispatches_all_ml2_reports_and_vpnaas_methods() {
    let backend = Arc::new(FakeRpcBackend {
        fail_device: Some("p-bad".into()),
        ..Default::default()
    });
    let disp = Ml2RpcDispatcher::new(backend.clone());

    assert_eq!(
        disp.dispatch("q-reports-plugin", &env("has_alive_neutron_server", json!({})))
            .await
            .unwrap(),
        json!(true)
    );
    assert!(
        disp.dispatch(
            "q-reports-plugin",
            &env("report_state", json!({ "agent_state": { "host": "h1" } }))
        )
        .await
        .is_ok()
    );
    assert_eq!(backend.reported_states.lock().unwrap().len(), 1);
    assert_eq!(
        disp.dispatch("q-reports-plugin", &env("get_agents", json!({})))
            .await
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        disp.dispatch("q-reports-plugin", &env("delete_agent", json!({ "id": "ag-1" })))
            .await
            .unwrap(),
        json!(true)
    );
    assert_eq!(
        disp.dispatch("q-reports-plugin", &env("delete_agent", json!({ "id": "missing" })))
            .await
            .unwrap(),
        json!(false)
    );

    assert_eq!(
        disp.dispatch("q-plugin", &env("get_device_details", json!({ "device": "p-known" })))
            .await
            .unwrap()["port_id"],
        "p-known"
    );
    assert_eq!(
        disp.dispatch("q-plugin", &env("get_device_details", json!({ "device": "p-none" })))
            .await
            .unwrap()["device"],
        "p-none"
    );
    let list_res = disp
        .dispatch(
            "q-plugin",
            &env("get_devices_details_list", json!({ "devices": ["p-known", "p-none"] })),
        )
        .await
        .unwrap();
    assert_eq!(list_res.as_array().unwrap().len(), 2);

    let with_failed = disp
        .dispatch(
            "q-plugin",
            &env(
                "get_devices_details_list_and_failed_devices",
                json!({ "devices": ["p-known", "p-bad", "p-none"] }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(with_failed["devices"].as_array().unwrap().len(), 2);
    assert_eq!(with_failed["failed_devices"], json!(["p-bad"]));

    assert_eq!(
        disp.dispatch("q-plugin", &env("get_network_details", json!({ "network_id": "n-1" })))
            .await
            .unwrap()["mtu"],
        1442
    );
    assert_eq!(
        disp.dispatch(
            "q-plugin",
            &env("get_ports_by_vnic_type_and_host", json!({ "vnic_type": "normal", "host": "c1" }))
        )
        .await
        .unwrap()[0]["binding:host_id"],
        "c1"
    );

    assert!(
        disp.dispatch("q-plugin", &env("update_device_up", json!({ "device": "p-1" })))
            .await
            .is_ok()
    );
    assert!(
        disp.dispatch("q-plugin", &env("update_port_status_to_active", json!({ "port_id": "p-2" })))
            .await
            .is_ok()
    );
    assert_eq!(
        disp.dispatch("q-plugin", &env("update_device_down", json!({ "device": "p-3" })))
            .await
            .unwrap()["exists"],
        true
    );
    let dev_list = disp
        .dispatch(
            "q-plugin",
            &env(
                "update_device_list",
                json!({ "devices_up": ["p-4", "p-bad"], "devices_down": ["p-5", "p-bad"] }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(dev_list["devices_up"], json!(["p-4"]));
    assert_eq!(dev_list["failed_devices_up"], json!(["p-bad"]));
    assert_eq!(dev_list["devices_down"], json!(["p-5"]));
    assert_eq!(dev_list["failed_devices_down"], json!(["p-bad"]));

    let tun = disp
        .dispatch(
            "q-plugin",
            &env("tunnel_sync", json!({ "tunnel_ip": "10.0.0.2", "tunnel_type": "geneve" })),
        )
        .await
        .unwrap();
    assert_eq!(tun["tunnels"][0]["ip_address"], "10.0.0.2");
    assert_eq!(
        disp.dispatch("q-plugin", &env("notify_l2pop_port_wiring", json!({})))
            .await
            .unwrap(),
        Value::Null
    );

    // VPNaaS callbacks
    assert_eq!(
        disp.dispatch("q-plugin", &env("get_subnet_info", json!({ "subnet_id": "s-1" })))
            .await
            .unwrap()["cidr"],
        "10.0.0.0/24"
    );
    assert!(
        disp.dispatch("q-plugin", &env("get_subnet_info", json!({ "subnet_id": "missing" })))
            .await
            .unwrap()
            .is_null()
    );
    assert_eq!(
        disp.dispatch(
            "q-plugin",
            &env("get_vpn_transit_network_details", json!({ "router_id": "r-1" }))
        )
        .await
        .unwrap()["gw_port"]["id"],
        "gw-1"
    );

    // Unknown method + missing args increment errors_total
    assert!(disp.dispatch("q-plugin", &env("nope", json!({}))).await.is_err());
    assert!(disp.dispatch("q-plugin", &env("report_state", json!({}))).await.is_err());
    assert!(disp.dispatch("q-plugin", &env("get_device_details", json!({}))).await.is_err());
    assert_eq!(disp.errors_total.load(Ordering::Relaxed), 3);
    assert!(disp.calls_total.load(Ordering::Relaxed) >= 20);
}
