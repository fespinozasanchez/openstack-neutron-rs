use neutron_ovn::ovsdb::{OvnError, OvsdbClient, ovsdb_map};
use serde_json::{Value, json};
use std::net::Ipv4Addr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_mock_ovsdb(
    handler: impl Fn(Value) -> Vec<u8> + Send + Sync + 'static,
) -> String {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = std::sync::Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let h = std::sync::Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req: Value = serde_json::from_slice(&buf[..n]).unwrap_or(Value::Null);
                let resp = h(req);
                let _ = stream.write_all(&resp).await;
            });
        }
    });

    format!("tcp:{addr}")
}

#[tokio::test]
async fn ovsdb_client_is_configured_and_fails_over_on_not_leader() {
    let empty = OvsdbClient::new(vec![]);
    assert!(!empty.is_configured());
    assert!(empty.transact("OVN_Northbound", vec![]).await.unwrap().is_empty());

    let follower = spawn_mock_ovsdb(|_| {
        serde_json::to_vec(&json!({
            "id": 1,
            "error": null,
            "result": [{"error": "not leader"}]
        }))
        .unwrap()
    })
    .await;

    let leader = spawn_mock_ovsdb(|req| {
        let table = req["params"][1]["table"].as_str().unwrap_or("");
        let rows = match table {
            "Logical_Switch" => json!([{"name": "neutron-net-1"}]),
            "Logical_Switch_Port" => json!([{"name": "lsp-1"}]),
            "Logical_Router" => json!([{"name": "neutron-rtr-1"}]),
            "Chassis" => json!([{"name": "hv-1"}]),
            "Port_Binding" => json!([{"logical_port": "lsp-1"}]),
            "Open_vSwitch" => json!([{"external_ids": ovsdb_map(&[("system-id", "chassis-42")])}]),
            _ => json!([]),
        };
        // Include leading non-JSON bytes and unbalanced/escaped braces & quotes inside strings
        // to strictly verify RFC 7047 framing in read_json_object.
        let mut payload = b"noise}\n".to_vec();
        payload.extend_from_slice(
            &serde_json::to_vec(&json!({
                "id": 1,
                "error": null,
                "result": [{"rows": rows, "note": "escaped \"quote\" and }}} unbalanced braces"}]
            }))
            .unwrap(),
        );
        payload
    })
    .await;

    let client = OvsdbClient::new(vec![follower, leader]);
    assert!(client.is_configured());

    let switches = client.list_logical_switches("OVN_Northbound").await.unwrap();
    assert_eq!(switches, vec![json!({"name": "neutron-net-1"})]);

    let lsps = client.list_logical_switch_ports("OVN_Northbound").await.unwrap();
    assert_eq!(lsps, vec![json!({"name": "lsp-1"})]);

    let routers = client.list_logical_routers("OVN_Northbound").await.unwrap();
    assert_eq!(routers, vec![json!({"name": "neutron-rtr-1"})]);

    let chassis = client.list_sb_chassis("OVN_Southbound").await.unwrap();
    assert_eq!(chassis, vec![json!({"name": "hv-1"})]);

    let bindings = client.list_sb_port_bindings("OVN_Southbound").await.unwrap();
    assert_eq!(bindings, vec![json!({"logical_port": "lsp-1"})]);

    let sys_id = client.get_local_system_id().await.unwrap();
    assert_eq!(sys_id.as_deref(), Some("chassis-42"));
}

#[tokio::test]
async fn ovsdb_client_reports_jsonrpc_error_and_truncated_eof() {
    let err_ep = spawn_mock_ovsdb(|_| {
        serde_json::to_vec(&json!({
            "id": 1,
            "error": "syntax error",
            "result": null
        }))
        .unwrap()
    })
    .await;
    let err_client = OvsdbClient::new(vec![err_ep]);
    assert!(matches!(
        err_client.select("OVN_Northbound", "Logical_Switch", vec![], None).await,
        Err(OvnError::Transaction(_))
    ));

    let eof_ep = spawn_mock_ovsdb(|_| b"{\"id\":1,\"result\":[".to_vec()).await;
    let eof_client = OvsdbClient::new(vec![eof_ep]);
    assert!(matches!(
        eof_client.select("OVN_Northbound", "Logical_Switch", vec![], None).await,
        Err(OvnError::Protocol(_))
    ));
}
