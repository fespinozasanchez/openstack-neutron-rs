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
        stateful: true,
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

#[test]
fn ovsdb_tls_config_from_opts_and_client_metadata() {
    assert!(OvsdbTlsConfig::from_opts(None, None, None).is_none());
    assert!(OvsdbTlsConfig::from_opts(Some("".into()), Some("   ".into()), Some("\t".into())).is_none());

    let ca_only = OvsdbTlsConfig::from_opts(None, None, Some("/tmp/ca.pem".into())).unwrap();
    assert_eq!(ca_only.private_key, None);
    assert_eq!(ca_only.certificate, None);
    assert_eq!(ca_only.ca_cert.as_deref(), Some("/tmp/ca.pem"));

    let key_only = OvsdbTlsConfig::from_opts(Some("/tmp/key.pem".into()), Some("  ".into()), None).unwrap();
    assert_eq!(key_only.private_key.as_deref(), Some("/tmp/key.pem"));
    assert_eq!(key_only.certificate, None);
    assert_eq!(key_only.ca_cert, None);

    let cert_only = OvsdbTlsConfig::from_opts(None, Some("/tmp/cert.pem".into()), None).unwrap();
    assert_eq!(cert_only.private_key, None);
    assert_eq!(cert_only.certificate.as_deref(), Some("/tmp/cert.pem"));

    let full = OvsdbTlsConfig::from_opts(
        Some("/tmp/k.pem".into()),
        Some("/tmp/c.pem".into()),
        Some("/tmp/ca.pem".into()),
    )
    .unwrap();

    let tcp = OvsdbClient::new(vec!["tcp:127.0.0.1:6641".into()]);
    assert!(tcp.is_configured());
    assert!(!tcp.has_tls_endpoints());
    assert!(tcp.tls_config().is_none());
    let tcp_dbg = format!("{tcp:?}");
    assert!(tcp_dbg.contains("OvsdbClient"));
    assert!(tcp_dbg.contains("tls_configured: false"));

    let ssl_cfg = OvsdbClient::with_tls(vec!["ssl:127.0.0.1:6642".into()], Some(full));
    assert!(ssl_cfg.has_tls_endpoints());
    assert_eq!(
        ssl_cfg.tls_config().and_then(|t| t.ca_cert.as_deref()),
        Some("/tmp/ca.pem")
    );
    let ssl_dbg = format!("{ssl_cfg:?}");
    assert!(ssl_dbg.contains("Ssl"));

    // Empty scheme values are dropped cleanly
    let empty_ssl = OvsdbClient::new(vec!["ssl:".into(), "tcp:".into(), "unix:".into(), "   ".into()]);
    assert!(!empty_ssl.is_configured());
    assert!(!empty_ssl.has_tls_endpoints());

    // Unrecognized schemes and URL-style `://` endpoints are rejected instead of defaulting to TCP
    for bad in [
        "udp://127.0.0.1:6641",
        "udp:127.0.0.1:6641",
        "udp:6641",
        "http://127.0.0.1:6641",
        "http:127.0.0.1:6641",
        "https://127.0.0.1:6641",
        "tcp://127.0.0.1:6641",
        "ssl://127.0.0.1:6642",
        "ptcp:6641",
        "pssl:6642",
        "punix:/tmp/ovsdb.sock",
        "foo:bar",
        "bare-host-no-port",
        "[::1]:notaport",
        ":6641",
    ] {
        let c = OvsdbClient::new(vec![bad.into()]);
        assert!(!c.is_configured(), "endpoint {bad:?} must be rejected");
    }

    // Supported explicit schemes and bare host:port endpoints are accepted
    for good in [
        "tcp:127.0.0.1:6641",
        "ssl:127.0.0.1:6642",
        "unix:/run/ovn/ovnnb_db.sock",
        "127.0.0.1:6641",
        "[::1]:6641",
    ] {
        let c = OvsdbClient::new(vec![good.into()]);
        assert!(c.is_configured(), "endpoint {good:?} must be accepted");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn unix_endpoint_roundtrips_jsonrpc_over_domain_socket() {
    use tokio::net::UnixListener;

    let sock_path = std::env::temp_dir().join(format!("neutron_ovsdb_unix_{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n > 0 {
                let resp = json!({"id": 1, "error": null, "result": [{"rows": [{"name": "neutron-net-unix"}]}]});
                let _ = stream.write_all(&serde_json::to_vec(&resp).unwrap()).await;
            }
        }
    });

    let client = OvsdbClient::new(vec![format!("unix:{}", sock_path.display())]);
    assert!(client.is_configured());
    assert!(!client.has_tls_endpoints());
    let rows = client.list_logical_switches("OVN_Northbound").await.unwrap();
    let _ = std::fs::remove_file(&sock_path);
    assert_eq!(rows, vec![json!({"name": "neutron-net-unix"})]);
}

#[tokio::test]
async fn ssl_endpoint_rejects_missing_empty_and_mismatched_certs_and_reports_display_addr() {
    let dir = std::env::temp_dir().join(format!("neutron_ovsdb_tls_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let empty_ca = dir.join("empty_ca.pem");
    std::fs::write(&empty_ca, "").unwrap();

    // Missing CA path
    let c_missing_ca = OvsdbClient::with_tls(
        vec!["ssl:127.0.0.1:1".into()],
        OvsdbTlsConfig::from_opts(None, None, Some(dir.join("missing_ca.pem").display().to_string())),
    );
    let err = c_missing_ca.select("OVN_Northbound", "NB_Global", vec![], None).await.unwrap_err();
    assert!(err.to_string().contains("CA cert"), "got: {err}");

    // Empty CA file
    let c_empty_ca = OvsdbClient::with_tls(
        vec!["ssl:127.0.0.1:1".into()],
        OvsdbTlsConfig::from_opts(None, None, Some(empty_ca.display().to_string())),
    );
    let err = c_empty_ca.select("OVN_Northbound", "NB_Global", vec![], None).await.unwrap_err();
    assert!(err.to_string().contains("no certificates"), "got: {err}");

    // Explicit error when ssl: has no TLS config at all
    let c_ssl_nocfg = OvsdbClient::new(vec!["ssl:127.0.0.1:6649".into()]);
    let err = c_ssl_nocfg.select("OVN_Northbound", "NB_Global", vec![], None).await.unwrap_err();
    assert!(
        err.to_string().contains("without TLS certificates"),
        "got: {err}"
    );

    // Display formatting in connect error message for tcp:
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let unused_addr = listener.local_addr().unwrap();
    drop(listener);
    let c_tcp_dead = OvsdbClient::new(vec![format!("tcp:{unused_addr}")]);
    let err = c_tcp_dead.select("OVN_Northbound", "NB_Global", vec![], None).await.unwrap_err();
    assert!(err.to_string().contains(&format!("tcp:{unused_addr}")), "got: {err}");

    // Generate two independent ephemeral self-signed certs via openssl to test valid CA + mismatched pair + key-only
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.crt");
    let other_key = dir.join("other.key");
    let other_cert = dir.join("other.crt");
    let gen_cert = |key: &std::path::Path, cert: &std::path::Path, cn: &str| {
        let status = std::process::Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", &key.display().to_string(),
                "-out", &cert.display().to_string(),
                "-days", "1", "-subj", &format!("/CN={cn}"),
            ])
            .output();
        status.map(|o| o.status.success()).unwrap_or(false)
    };
    if gen_cert(&ca_key, &ca_cert, "test-ca") && gen_cert(&other_key, &other_cert, "test-other") {
        // Key without cert
        let c_key_only = OvsdbClient::with_tls(
            vec!["ssl:127.0.0.1:1".into()],
            OvsdbTlsConfig::from_opts(Some(ca_key.display().to_string()), None, Some(ca_cert.display().to_string())),
        );
        let err = c_key_only.select("OVN_Northbound", "NB_Global", vec![], None).await.unwrap_err();
        assert!(err.to_string().contains("both certificate and private_key"), "got: {err}");

        // Mismatched cert/key pair
        let c_mismatch = OvsdbClient::with_tls(
            vec!["ssl:127.0.0.1:1".into()],
            OvsdbTlsConfig::from_opts(
                Some(other_key.display().to_string()),
                Some(ca_cert.display().to_string()),
                Some(ca_cert.display().to_string()),
            ),
        );
        let err = c_mismatch.select("OVN_Northbound", "NB_Global", vec![], None).await.unwrap_err();
        assert!(err.to_string().contains("Invalid OVSDB mTLS cert/key pair"), "got: {err}");

        // Valid matching cert/key pair initializes TLS connector cleanly and includes ssl:<addr> in connect errors
        let c_ok = OvsdbClient::with_tls(
            vec![format!("ssl:{unused_addr}")],
            OvsdbTlsConfig::from_opts(
                Some(ca_key.display().to_string()),
                Some(ca_cert.display().to_string()),
                Some(ca_cert.display().to_string()),
            ),
        );
        assert!(format!("{c_ok:?}").contains("tls_configured: true"));
        let err = c_ok.select("OVN_Northbound", "NB_Global", vec![], None).await.unwrap_err();
        assert!(err.to_string().contains(&format!("ssl:{unused_addr}")), "got: {err}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sg_rule_acl_match_and_chassis_liveness_edge_cases() {
    // Empty/null optional fields produce clean base match
    let minimal = OvnSgRuleSpec {
        rule_id: "r-min".into(),
        sg_id: "sg-1".into(),
        direction: "ingress".into(),
        ethertype: "IPv4".into(),
        protocol: Some("".into()),
        port_range_min: None,
        port_range_max: None,
        remote_ip_prefix: Some("".into()),
        remote_group_id: Some("".into()),
        remote_address_group_id: Some("".into()),
        stateful: true,
    };
    assert_eq!(LiveOvnClient::build_sg_rule_acl_match(&minimal), "outport == @pg_sg_1 && ip4");

    // remote_ip_prefix + ICMPv4 with type/code (1:1 with neutron/common/ovn/acl.py:120-137)
    let icmp_v4 = OvnSgRuleSpec {
        protocol: Some("icmp".into()),
        port_range_min: Some(8),
        port_range_max: Some(0),
        remote_ip_prefix: Some("10.0.0.0/8".into()),
        ..minimal.clone()
    };
    assert_eq!(
        LiveOvnClient::build_sg_rule_acl_match(&icmp_v4),
        "outport == @pg_sg_1 && ip4 && ip4.src == 10.0.0.0/8 && icmp4 && icmp4.type == 8 && icmp4.code == 0"
    );

    // Combined remote_ip_prefix + remote_group_id + remote_address_group_id on IPv6 egress
    let combo_v6 = OvnSgRuleSpec {
        direction: "egress".into(),
        ethertype: "ipv6".into(),
        protocol: Some("sctp".into()),
        port_range_min: Some(5000),
        port_range_max: Some(5010),
        remote_ip_prefix: Some("2001:db8::/32".into()),
        remote_group_id: Some("rg-1".into()),
        remote_address_group_id: Some("ag-1".into()),
        ..minimal.clone()
    };
    assert_eq!(
        LiveOvnClient::build_sg_rule_acl_match(&combo_v6),
        "inport == @pg_sg_1 && ip6 && ip6.dst == 2001:db8::/32 && ip6.dst == $pg_rg_1_ip6 && ip6.dst == $ag_ag_1_ip6 && sctp && 5000 <= sctp.dst <= 5010"
    );

    // Protocol with only port_range_min emits lower bound (1:1 with neutron/common/ovn/acl.py)
    let half_range = OvnSgRuleSpec {
        protocol: Some("tcp".into()),
        port_range_min: Some(80),
        port_range_max: None,
        remote_ip_prefix: None,
        remote_group_id: None,
        remote_address_group_id: None,
        ..minimal
    };
    assert_eq!(LiveOvnClient::build_sg_rule_acl_match(&half_range), "outport == @pg_sg_1 && ip4 && tcp && tcp.dst >= 80");

    // Chassis liveness exact boundaries & delta math (kills `-` -> `/` and `<` -> `<=`)
    let now_ms = 1_700_000_000_000i64;
    // Exact boundary: age == agent_down_time * 1000 -> dead
    assert!(!LiveOvnClient::is_chassis_alive(None, None, Some(now_ms - 75_000), now_ms, 75));
    // 1 ms before boundary -> alive
    assert!(LiveOvnClient::is_chassis_alive(None, None, Some(now_ms - 74_999), now_ms, 75));
    // Zero delta (caught up) & negative delta (chassis ahead) with stale timestamp -> alive
    assert!(LiveOvnClient::is_chassis_alive(Some(10), Some(10), Some(now_ms - 500_000), now_ms, 75));
    assert!(LiveOvnClient::is_chassis_alive(Some(10), Some(12), Some(now_ms - 500_000), now_ms, 75));
    // Delta = 3 where integer division 10 / 7 == 1 would falsely pass -> dead
    assert!(!LiveOvnClient::is_chassis_alive(Some(10), Some(7), Some(now_ms - 500_000), now_ms, 75));
    // Future timestamp (negative age) -> alive
    assert!(LiveOvnClient::is_chassis_alive(None, None, Some(now_ms + 5_000), now_ms, 75));
    // Missing one nb_cfg falls back to timestamp
    assert!(!LiveOvnClient::is_chassis_alive(Some(10), None, Some(now_ms - 80_000), now_ms, 75));
    assert!(LiveOvnClient::is_chassis_alive(None, Some(10), Some(now_ms - 10_000), now_ms, 75));
}
