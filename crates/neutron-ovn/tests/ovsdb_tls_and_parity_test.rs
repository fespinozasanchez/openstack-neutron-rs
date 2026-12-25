use neutron_ovn::ovsdb::{OvnError, OvsdbClient, OvsdbTlsConfig, ovsdb_map};
use neutron_ovn::{LiveOvnClient, OvnSgRuleSpec};
use serde_json::{Value, json};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn ssl_endpoint_never_downgrades_to_plaintext() {
    // Bind a plain TCP listener to prove the client refuses to connect without TLS config.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(Mutex::new(false));
    let accepted_clone = Arc::clone(&accepted);
    tokio::spawn(async move {
        if listener.accept().await.is_ok() {
            *accepted_clone.lock().unwrap() = true;
        }
    });

    let client = OvsdbClient::new(vec![format!("ssl:{addr}")]);
    assert!(client.has_tls_endpoints());
    let err = client
        .select("OVN_Northbound", "NB_Global", vec![], None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, OvnError::Connect(ref msg) if msg.contains("plaintext") || msg.contains("ca_cert")),
        "expected explicit TLS error, got: {err}"
    );
    assert!(!*accepted.lock().unwrap(), "must never open plain TCP for ssl: endpoint");

    // Partial mTLS config (cert without key) must fail loudly.
    let partial = OvsdbTlsConfig::from_opts(None, Some("/nonexistent/cert.pem".into()), Some("/nonexistent/ca.pem".into()));
    let client_partial = OvsdbClient::with_tls(vec![format!("ssl:{addr}")], partial);
    assert!(matches!(
        client_partial.select("OVN_Northbound", "NB_Global", vec![], None).await,
        Err(OvnError::Connect(_))
    ));
}

#[test]
fn sg_rule_acl_match_supports_remote_group_and_address_group() {
    let base = OvnSgRuleSpec {
        rule_id: "r-1".into(),
        sg_id: "11111111-2222-3333-4444-555555555555".into(),
        direction: "ingress".into(),
        ethertype: "IPv4".into(),
        protocol: Some("tcp".into()),
        port_range_min: Some(443),
        port_range_max: Some(443),
        remote_ip_prefix: None,
        remote_group_id: Some("aaaa-bbbb".into()),
        remote_address_group_id: None,
    };
    assert_eq!(
        LiveOvnClient::build_sg_rule_acl_match(&base),
        "outport == @pg_11111111_2222_3333_4444_555555555555 && ip4 && ip4.src == $pg_aaaa_bbbb_ip4 && tcp && tcp.dst == 443"
    );

    let ag_v6 = OvnSgRuleSpec {
        direction: "egress".into(),
        ethertype: "IPv6".into(),
        protocol: Some("udp".into()),
        port_range_min: Some(1000),
        port_range_max: Some(2000),
        remote_group_id: None,
        remote_address_group_id: Some("cccc-dddd".into()),
        ..base.clone()
    };
    assert_eq!(
        LiveOvnClient::build_sg_rule_acl_match(&ag_v6),
        "inport == @pg_11111111_2222_3333_4444_555555555555 && ip6 && ip6.dst == $ag_cccc_dddd_ip6 && udp && 1000 <= udp.dst <= 2000"
    );

    assert_eq!(
        LiveOvnClient::ovn_pg_addrset_name("aa-bb", "ip4"),
        "pg_aa_bb_ip4"
    );
    assert_eq!(
        LiveOvnClient::ovn_ag_addrset_name("cc-dd", "ip6"),
        "ag_cc_dd_ip6"
    );
    assert_eq!(LiveOvnClient::ovn_as_name("cc-dd"), "ag_cc_dd_ip4");
}

#[test]
fn chassis_liveness_matches_upstream_nb_cfg_and_timeout_rules() {
    let now_ms = 1_700_000_000_000i64;
    // Missing Chassis_Private timestamp -> dead
    assert!(!LiveOvnClient::is_chassis_alive(Some(10), Some(10), None, now_ms, 75));
    // Caught up within 1 nb_cfg -> alive even if timestamp is old
    assert!(LiveOvnClient::is_chassis_alive(
        Some(10),
        Some(9),
        Some(now_ms - 500_000),
        now_ms,
        75
    ));
    // Lagging nb_cfg within agent_down_time -> alive
    assert!(LiveOvnClient::is_chassis_alive(
        Some(10),
        Some(5),
        Some(now_ms - 30_000),
        now_ms,
        75
    ));
    // Lagging nb_cfg past agent_down_time -> dead
    assert!(!LiveOvnClient::is_chassis_alive(
        Some(10),
        Some(5),
        Some(now_ms - 90_000),
        now_ms,
        75
    ));
    // No NB_Global nb_cfg -> falls back strictly to timestamp freshness
    assert!(LiveOvnClient::is_chassis_alive(
        None,
        None,
        Some(now_ms - 10_000),
        now_ms,
        75
    ));
    assert!(!LiveOvnClient::is_chassis_alive(
        None,
        None,
        Some(now_ms - 120_000),
        now_ms,
        75
    ));
}

#[tokio::test]
async fn list_sb_chassis_selects_other_config_and_registers_metadata_id() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_requests = Arc::new(Mutex::new(Vec::<Value>::new()));
    let seen_clone = Arc::clone(&seen_requests);
    let already_set = Arc::new(Mutex::new(false));
    let already_clone = Arc::clone(&already_set);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_clone);
            let set_flag = Arc::clone(&already_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req: Value = serde_json::from_slice(&buf[..n]).unwrap();
                seen.lock().unwrap().push(req.clone());
                let op = req["params"][1]["op"].as_str().unwrap_or("");
                let table = req["params"][1]["table"].as_str().unwrap_or("");
                let resp = if op == "select" && table == "Chassis" {
                    json!({"id": 1, "error": null, "result": [{"rows": [{"name": "ch-1", "other_config": ovsdb_map(&[("ovn-bridge-mappings", "physnet1:br-ex")])}]}]})
                } else if op == "select" && table == "Chassis_Private" {
                    let ext = if *set_flag.lock().unwrap() {
                        ovsdb_map(&[("neutron:ovn-metadata-id", "existing-meta-id")])
                    } else {
                        ovsdb_map(&[])
                    };
                    json!({"id": 1, "error": null, "result": [{"rows": [{"_uuid": ["uuid", "u1"], "name": "ch-1", "external_ids": ext}]}]})
                } else if op == "mutate" && table == "Chassis_Private" {
                    *set_flag.lock().unwrap() = true;
                    json!({"id": 1, "error": null, "result": [{"count": 1}]})
                } else {
                    json!({"id": 1, "error": null, "result": [{}]})
                };
                let _ = stream.write_all(&serde_json::to_vec(&resp).unwrap()).await;
            });
        }
    });

    let client = OvsdbClient::new(vec![format!("tcp:{addr}")]);
    let rows = client.list_sb_chassis("OVN_Southbound").await.unwrap();
    assert_eq!(rows.len(), 1);
    let cols = seen_requests.lock().unwrap()[0]["params"][1]["columns"]
        .as_array()
        .unwrap()
        .clone();
    assert!(cols.iter().any(|c| c == "other_config"), "Chassis select must include other_config");
    assert!(cols.iter().any(|c| c == "external_ids"), "Chassis select must include external_ids");

    // First call inserts new metadata ID
    let id1 = client
        .ensure_chassis_private_external_id("OVN_Southbound", "ch-1", "neutron:ovn-metadata-id", "meta-1")
        .await
        .unwrap();
    assert_eq!(id1.as_deref(), Some("meta-1"));

    // Second call preserves existing metadata ID without mutating
    let id2 = client
        .ensure_chassis_private_external_id("OVN_Southbound", "ch-1", "neutron:ovn-metadata-id", "meta-2")
        .await
        .unwrap();
    assert_eq!(id2.as_deref(), Some("existing-meta-id"));
}
