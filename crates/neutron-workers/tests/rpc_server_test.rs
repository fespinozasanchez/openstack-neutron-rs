use std::sync::{Arc, Mutex};
use std::sync::atomic::Ordering;

use async_trait::async_trait;
use neutron_rpc::{DecodedOsloEnvelope, RpcDispatcher};
use neutron_workers::{
    Ml2RpcDispatcher, NeutronRpcBackend, build_neutron_rpc_bindings, build_service_plugin_list,
    filter_and_sort_subnets, filter_router_ids, is_valid_dhcp_device_id, parse_fip_statuses,
};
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

    async fn get_vpn_services_on_host(&self, host: &str) -> Result<Vec<Value>, String> {
        Ok(vec![json!({ "id": "vpn-1", "host": host, "ipsec_site_connections": [] })])
    }

    async fn update_vpn_status(&self, status_list: &[Value]) -> Result<usize, String> {
        Ok(status_list.len())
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

    async fn get_active_networks(&self, host: Option<&str>) -> Result<Vec<Value>, String> {
        if host == Some("empty-host") {
            return Ok(vec![]);
        }
        Ok(vec![json!({ "id": "net-1" }), json!({ "id": "net-2" })])
    }

    async fn get_network_info(
        &self,
        network_id: &str,
        enable_dhcp: Option<bool>,
    ) -> Result<Option<Value>, String> {
        if network_id == "missing" {
            return Ok(None);
        }
        Ok(Some(json!({
            "id": network_id,
            "enable_dhcp_filter": enable_dhcp,
            "subnets": [],
            "ports": []
        })))
    }

    async fn create_dhcp_port(
        &self,
        host: &str,
        port_req: &Value,
    ) -> Result<Option<Value>, String> {
        Ok(Some(json!({
            "id": "dhcp-p1",
            "binding:host_id": host,
            "device_owner": "network:dhcp",
            "network_id": port_req["port"]["network_id"]
        })))
    }

    async fn update_dhcp_port(
        &self,
        host: &str,
        port_id: &str,
        _port_req: &Value,
    ) -> Result<Option<Value>, String> {
        Ok(Some(json!({ "id": port_id, "binding:host_id": host })))
    }

    async fn release_dhcp_port(&self, _network_id: &str, _device_id: &str) -> Result<u64, String> {
        Ok(1)
    }

    async fn get_router_ids(&self, _host: Option<&str>) -> Result<Vec<String>, String> {
        Ok(vec!["r-1".into(), "r-2".into()])
    }

    async fn sync_routers(&self, router_ids: Option<&[String]>) -> Result<Vec<Value>, String> {
        let ids = router_ids.unwrap_or(&[]);
        if ids.is_empty() {
            Ok(vec![json!({ "id": "r-1" }), json!({ "id": "r-2" })])
        } else {
            Ok(ids.iter().map(|id| json!({ "id": id })).collect())
        }
    }

    async fn update_floatingip_statuses(
        &self,
        _router_id: &str,
        statuses: &[(String, String)],
    ) -> Result<usize, String> {
        Ok(statuses.len())
    }

    async fn get_service_plugin_list(&self) -> Result<Vec<String>, String> {
        Ok(build_service_plugin_list(true, true, true, true, true)
            .into_iter()
            .map(String::from)
            .collect())
    }

    async fn get_external_network_id(&self) -> Result<Option<String>, String> {
        Ok(Some("ext-net-1".into()))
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
fn builds_all_fifteen_neutron_rpc_bindings() {
    let bindings = build_neutron_rpc_bindings("neutron", "ctrl-1");
    assert_eq!(bindings.len(), 15);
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
            "q-dhcp-plugin",
            "q-dhcp-plugin.ctrl-1",
            "q-dhcp-plugin_fanout",
            "q-l3-plugin",
            "q-l3-plugin.ctrl-1",
            "q-l3-plugin_fanout",
            "ipsec_driver",
            "ipsec_driver.ctrl-1",
            "ipsec_driver_fanout",
        ]
    );
    assert!(!bindings[0].is_fanout);
    assert!(bindings[2].is_fanout);
    assert!(bindings[5].is_fanout);
    assert!(bindings[8].is_fanout);
    assert!(bindings[11].is_fanout);
    assert!(bindings[14].is_fanout);
}

#[test]
fn rpc_helpers_filter_validate_and_classify() {
    let subnets = vec![
        json!({ "id": "s-2", "enable_dhcp": true }),
        json!({ "id": "s-1", "enable_dhcp": true }),
        json!({ "id": "s-0", "enable_dhcp": false }),
    ];
    let dhcp_only = filter_and_sort_subnets(subnets.clone(), Some(true));
    assert_eq!(dhcp_only.len(), 2);
    assert_eq!(dhcp_only[0]["id"], "s-1");
    assert_eq!(dhcp_only[1]["id"], "s-2");
    assert_eq!(filter_and_sort_subnets(subnets.clone(), Some(false)).len(), 1);
    assert_eq!(filter_and_sort_subnets(subnets, None).len(), 3);

    let expected_h1 = neutron_workers::rpc_helpers::get_dhcp_agent_device_id("n1", "h1", None);
    assert!(is_valid_dhcp_device_id("reserved_dhcp_port", "n1", "h1"));
    assert!(is_valid_dhcp_device_id(&expected_h1, "n1", "h1"));
    assert!(is_valid_dhcp_device_id(&format!("{expected_h1}-42"), "n1", "h1"));
    assert!(!is_valid_dhcp_device_id(&expected_h1, "n1", "h2"));
    assert!(!is_valid_dhcp_device_id("dhcp1234-n1", "n1", "h1"));
    assert!(!is_valid_dhcp_device_id("dhcpn1", "n1", "h1"));
    assert!(!is_valid_dhcp_device_id("dhcp-eviln1", "n1", "h1"));
    assert!(!is_valid_dhcp_device_id("", "n1", "h1"));
    assert!(!is_valid_dhcp_device_id("   ", "n1", "h1"));
    assert!(!is_valid_dhcp_device_id("dhcp-n1", "", "h1"));
    assert!(!is_valid_dhcp_device_id("dhcp-n1", "n1", ""));
    assert!(!is_valid_dhcp_device_id("other-n1", "n1", "h1"));

    // Verify StoreRpcBackend::update_dhcp_port enforces is_valid_dhcp_device_id
    let rpc_src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/rpc_server.rs"),
    )
    .unwrap();
    let impl_start = rpc_src
        .find("impl NeutronRpcBackend for StoreRpcBackend")
        .expect("missing StoreRpcBackend impl");
    let impl_src = &rpc_src[impl_start..];
    let fn_start = impl_src.find("async fn update_dhcp_port(").unwrap();
    let fn_slice = &impl_src[fn_start..fn_start + 1200];
    let guard_pos = fn_slice.find("is_valid_dhcp_device_id(").expect("missing guard");
    let update_pos = fn_slice.find("rpc_update_dhcp_port(").expect("missing update call");
    assert!(guard_pos < update_pos, "DHCP device_id guard must run before rpc_update_dhcp_port");

    let parsed = parse_fip_statuses(&json!({ "f-2": "active", "f-1": "DOWN" })).unwrap();
    assert_eq!(parsed, vec![("f-1".into(), "DOWN".into()), ("f-2".into(), "ACTIVE".into())]);
    assert!(parse_fip_statuses(&json!({ "f-1": "BOGUS" })).is_err());
    assert!(parse_fip_statuses(&json!({ "": "ACTIVE" })).is_err());
    assert!(parse_fip_statuses(&json!({ "f-1": 123 })).is_err());
    assert!(parse_fip_statuses(&json!([])).is_err());

    let all = vec!["r-1".into(), "r-2".into(), "r-3".into()];
    assert_eq!(filter_router_ids(&all, None), all);
    assert_eq!(
        filter_router_ids(&all, Some(&["r-3".into(), "r-1".into()])),
        vec!["r-1".to_string(), "r-3".to_string()]
    );
    assert_eq!(
        build_service_plugin_list(true, false, true, false, true),
        vec!["router", "trunk", "vpnaas"]
    );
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
        disp.dispatch("q-plugin", &env("get_network_details", json!({ "network": "n-1" })))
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
        disp.dispatch("q-plugin", &env("update_port_status_to_active", json!({ "device": "p-2" })))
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
    assert_eq!(dev_list["devices_down"], json!([{ "device": "p-5", "exists": true }]));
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

    // q-dhcp-plugin callbacks
    assert_eq!(
        disp.dispatch("q-dhcp-plugin", &env("get_active_networks", json!({ "host": "h1" })))
            .await
            .unwrap(),
        json!(["net-1", "net-2"])
    );
    assert_eq!(
        disp.dispatch("q-dhcp-plugin", &env("get_active_networks_info", json!({ "host": "h1", "enable_dhcp_filter": false })))
            .await
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        disp.dispatch("q-dhcp-plugin", &env("get_network_info", json!({ "network_id": "net-1", "enable_dhcp": null })))
            .await
            .unwrap()["enable_dhcp_filter"],
        Value::Null
    );
    assert_eq!(
        disp.dispatch(
            "q-dhcp-plugin",
            &env("create_dhcp_port", json!({ "host": "h1", "port": { "port": { "network_id": "net-1" } } }))
        )
        .await
        .unwrap()["device_owner"],
        "network:dhcp"
    );
    assert_eq!(
        disp.dispatch(
            "q-dhcp-plugin",
            &env("update_dhcp_port", json!({ "host": "h1", "port_id": "dhcp-p1", "port": {} }))
        )
        .await
        .unwrap()["id"],
        "dhcp-p1"
    );
    assert!(
        disp.dispatch(
            "q-dhcp-plugin",
            &env("release_dhcp_port", json!({ "network_id": "net-1", "device_id": "dhcp-net-1" }))
        )
        .await
        .is_ok()
    );

    // q-l3-plugin callbacks
    assert_eq!(
        disp.dispatch("q-l3-plugin", &env("get_router_ids", json!({ "host": "h1" })))
            .await
            .unwrap(),
        json!(["r-1", "r-2"])
    );
    assert_eq!(
        disp.dispatch("q-l3-plugin", &env("sync_routers", json!({ "router_ids": ["r-2"] })))
            .await
            .unwrap(),
        json!([{ "id": "r-2" }])
    );
    assert!(
        disp.dispatch(
            "q-l3-plugin",
            &env("update_floatingip_statuses", json!({ "router_id": "r-1", "fip_statuses": { "f-1": "ACTIVE" } }))
        )
        .await
        .is_ok()
    );
    assert!(
        disp.dispatch(
            "q-l3-plugin",
            &env("update_floatingip_statuses", json!({ "router_id": "r-1", "fip_statuses": { "f-1": "INVALID" } }))
        )
        .await
        .is_err()
    );
    assert_eq!(
        disp.dispatch("q-l3-plugin", &env("get_service_plugin_list", json!({})))
            .await
            .unwrap(),
        json!(["router", "qos", "trunk", "port_forwarding", "vpnaas"])
    );
    assert_eq!(
        disp.dispatch("q-l3-plugin", &env("get_external_network_id", json!({})))
            .await
            .unwrap(),
        json!("ext-net-1")
    );

    // Unknown method + missing/invalid args increment errors_total
    assert!(disp.dispatch("q-plugin", &env("nope", json!({}))).await.is_err());
    assert!(disp.dispatch("q-plugin", &env("report_state", json!({}))).await.is_err());
    assert!(disp.dispatch("q-plugin", &env("get_device_details", json!({}))).await.is_err());
    assert_eq!(disp.errors_total.load(Ordering::Relaxed), 4);
    assert!(disp.calls_total.load(Ordering::Relaxed) >= 30);
}
