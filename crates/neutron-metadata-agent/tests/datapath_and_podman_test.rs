use std::collections::BTreeSet;
use std::sync::Mutex;

use async_trait::async_trait;
use neutron_metadata_agent::{
    DatapathError, DatapathExecutor, DesiredNetwork, PodmanError, SidecarManager, SidecarStatus,
    build_haproxy_container_spec, build_ovs_attach_ops, compute_desired_networks,
    compute_reconcile_plan, compute_stopped_stale_sidecars, parse_network_id_from_container_name,
    parse_podman_http_response, reconcile_once, render_haproxy_config_with_mode,
    sidecar_container_name, veth_pair_names,
};
use serde_json::json;

#[derive(Default)]
struct FakeExecutor {
    provisioned: Mutex<Vec<String>>,
    torn_down: Mutex<Vec<String>>,
}

#[async_trait]
impl DatapathExecutor for FakeExecutor {
    async fn provision_netns_and_ovs(&self, net: &DesiredNetwork) -> Result<(), DatapathError> {
        self.provisioned.lock().unwrap().push(net.network_id.clone());
        Ok(())
    }

    async fn teardown_netns_and_ovs(&self, network_id: &str) -> Result<(), DatapathError> {
        self.torn_down.lock().unwrap().push(network_id.to_string());
        Ok(())
    }
}

struct FakeSidecars {
    initial: Vec<SidecarStatus>,
    started: Mutex<Vec<(String, String)>>,
    removed: Mutex<Vec<String>>,
}

#[async_trait]
impl SidecarManager for FakeSidecars {
    async fn list_sidecars(&self) -> Result<Vec<SidecarStatus>, PodmanError> {
        Ok(self.initial.clone())
    }

    async fn ensure_running(&self, network_id: &str, config_path: &str) -> Result<(), PodmanError> {
        self.started
            .lock()
            .unwrap()
            .push((network_id.to_string(), config_path.to_string()));
        Ok(())
    }

    async fn remove_sidecar(&self, network_id: &str) -> Result<(), PodmanError> {
        self.removed.lock().unwrap().push(network_id.to_string());
        Ok(())
    }
}

#[test]
fn podman_naming_spec_and_http_parsing() {
    let net_id = "b323904b-3555-45a5-a53e-67c4f4d6096d";
    let name = sidecar_container_name(net_id);
    assert_eq!(name, "neutron_ovn_metadata_agent_haproxy_ovnmeta-b323904b-3555-45a5-a53e-67c4f4d6096d");
    assert_eq!(
        parse_network_id_from_container_name(&format!("/{name}")).as_deref(),
        Some(net_id)
    );
    assert_eq!(parse_network_id_from_container_name("other-container"), None);
    assert_eq!(
        parse_network_id_from_container_name("neutron_ovn_metadata_agent_haproxy_ovnmeta-"),
        None
    );

    let spec = build_haproxy_container_spec(
        net_id,
        "registry.example.org/haproxy:latest",
        "/var/lib/neutron/kolla/ovn-metadata-proxy/net.conf",
        "/host/meta",
        "/var/lib/neutron/kolla",
    );
    assert_eq!(spec["name"], name);
    assert_eq!(spec["image"], "registry.example.org/haproxy:latest");
    assert_eq!(spec["netns"]["nsmode"], "path");
    assert_eq!(spec["netns"]["value"], format!("/run/netns/ovnmeta-{net_id}"));
    assert_eq!(spec["mounts"][0]["source"], "/host/meta");
    assert_eq!(spec["labels"]["managed-by"], "neutron-ovn-metadata-agent-rs");

    // Plain response (including non-chunked Transfer-Encoding header)
    let (st, body) = parse_podman_http_response(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nContent-Length: 2\r\n\r\nOK",
    )
    .unwrap();
    assert_eq!(st, 200);
    assert_eq!(body, "OK");

    // Chunked response
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let (st2, body2) = parse_podman_http_response(chunked).unwrap();
    assert_eq!(st2, 200);
    assert_eq!(body2, "hello world");

    // Chunk with exact remaining byte length (no trailing CRLF) succeeds.
    let exact_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nexact";
    let (_, exact_body) = parse_podman_http_response(exact_chunk).unwrap();
    assert_eq!(exact_body, "exact");

    // Malformed responses
    assert!(parse_podman_http_response(b"broken").is_err());
    assert!(parse_podman_http_response(b"HTTP/1.1 BAD OK\r\n\r\n").is_err());
    assert!(parse_podman_http_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\nshort").is_err());
}

#[test]
fn compute_desired_networks_veth_names_and_ovs_ops() {
    let (h, n) = veth_pair_names("b323904b-3555-45a5-a53e-67c4f4d6096d");
    assert_eq!(h, "tapb323904b-30");
    assert_eq!(n, "tapb323904b-31");
    assert!(h.len() <= 15 && n.len() <= 15);

    let ops = build_ovs_attach_ops("br-int", &h, "lp-uuid-1");
    assert_eq!(ops.len(), 3);
    assert_eq!(ops[0]["table"], "Interface");
    assert_eq!(ops[0]["row"]["name"], h);
    assert_eq!(ops[1]["table"], "Port");
    assert_eq!(ops[2]["table"], "Bridge");
    assert_eq!(ops[2]["where"], json!([["name", "==", "br-int"]]));

    let bindings = vec![
        // VM port on our chassis for net-a
        json!({
            "type": "",
            "chassis": ["uuid", "ch-1"],
            "external_ids": ["map", [["neutron:network_name", "neutron-net-a"]]]
        }),
        // VM port on another chassis for net-b (must be ignored)
        json!({
            "type": "",
            "chassis": ["uuid", "ch-other"],
            "external_ids": ["map", [["neutron:network_name", "neutron-net-b"]]]
        }),
        // localport for net-a
        json!({
            "type": "localport",
            "logical_port": "lp-a",
            "mac": "fa:16:3e:12:f5:3e 10.242.0.2",
            "external_ids": ["map", [["neutron:network_name", "neutron-net-a"], ["neutron:cidrs", "10.242.0.2/24"]]]
        }),
        // localport for net-b
        json!({
            "type": "localport",
            "logical_port": "lp-b",
            "mac": "fa:16:3e:12:f5:3f 10.243.0.2",
            "external_ids": ["map", [["neutron:network_name", "neutron-net-b"], ["neutron:cidrs", "10.243.0.2/24"]]]
        }),
        // VM port on our chassis for net-no-localport (skipped cleanly)
        json!({
            "type": "",
            "chassis": ["uuid", "ch-1"],
            "external_ids": ["map", [["neutron:network_name", "neutron-net-nolp"]]]
        }),
    ];

    let desired = compute_desired_networks("ch-1", &bindings);
    assert_eq!(desired.len(), 1);
    assert_eq!(desired[0].network_id, "net-a");
    assert_eq!(desired[0].localport_name, "lp-a");
    assert_eq!(desired[0].mac, "fa:16:3e:12:f5:3e");
    assert_eq!(desired[0].cidrs, vec!["10.242.0.2/24"]);

    let existing: BTreeSet<String> = ["net-keep", "net-stale"].into_iter().map(str::to_string).collect();
    let desired_plan = vec![
        DesiredNetwork {
            network_id: "net-keep".into(),
            localport_name: "lp-k".into(),
            mac: "fa:16:3e:00:00:01".into(),
            cidrs: vec![],
        },
        DesiredNetwork {
            network_id: "net-new".into(),
            localport_name: "lp-n".into(),
            mac: "fa:16:3e:00:00:02".into(),
            cidrs: vec![],
        },
    ];
    let plan = compute_reconcile_plan(&desired_plan, &existing);
    assert_eq!(plan.to_provision.len(), 1);
    assert_eq!(plan.to_provision[0].network_id, "net-new");
    assert_eq!(plan.to_teardown, vec!["net-stale"]);
}

#[tokio::test]
async fn reconcile_once_provisions_new_keeps_existing_and_tears_down_stale() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_dir = dir.path().join("ovn-metadata-proxy");
    let pid_dir = dir.path().join("pids");

    let desired = vec![
        DesiredNetwork {
            network_id: "net-keep".into(),
            localport_name: "lp-keep".into(),
            mac: "fa:16:3e:00:00:01".into(),
            cidrs: vec!["10.0.0.2/24".into()],
        },
        DesiredNetwork {
            network_id: "net-new".into(),
            localport_name: "lp-new".into(),
            mac: "fa:16:3e:00:00:02".into(),
            cidrs: vec!["10.0.1.2/24".into()],
        },
    ];

    let exec = FakeExecutor::default();
    let sidecars = FakeSidecars {
        initial: vec![
            SidecarStatus { network_id: "net-keep".into(), running: true },
            SidecarStatus { network_id: "net-stale".into(), running: true },
        ],
        started: Mutex::new(Vec::new()),
        removed: Mutex::new(Vec::new()),
    };

    let rep = reconcile_once(
        &desired,
        &cfg_dir,
        &pid_dir,
        "/var/lib/neutron/kolla/metadata_proxy",
        2,
        &exec,
        &sidecars,
    )
    .await
    .unwrap();

    assert_eq!(rep.provisioned, 1);
    assert_eq!(rep.torn_down, 1);
    assert_eq!(*exec.provisioned.lock().unwrap(), vec!["net-new"]);
    assert_eq!(*exec.torn_down.lock().unwrap(), vec!["net-stale"]);
    assert_eq!(*sidecars.removed.lock().unwrap(), vec!["net-stale"]);
    assert_eq!(sidecars.started.lock().unwrap().len(), 1);
    assert_eq!(sidecars.started.lock().unwrap()[0].0, "net-new");

    // Foreground config omits `daemon` and logs to stdout
    let written = std::fs::read_to_string(cfg_dir.join("net-new.conf")).unwrap();
    assert!(!written.contains("daemon"));
    assert!(written.contains("log         stdout format raw local0 info"));
    assert!(written.contains("http-request add-header X-OVN-Network-ID net-new"));
    let daemon_cfg = render_haproxy_config_with_mode("net-new", "/sock", "/pids", 2, true).unwrap();
    assert!(daemon_cfg.contains("daemon\n"));
    assert!(daemon_cfg.contains("/dev/log"));
    assert_eq!(rep.reaped_stopped, 0);
}

#[test]
fn compute_stopped_stale_sidecars_excludes_desired_and_running_networks() {
    let desired = vec![
        DesiredNetwork {
            network_id: "net-active-running".into(),
            localport_name: "lp-1".into(),
            mac: "fa:16:3e:00:00:01".into(),
            cidrs: vec![],
        },
        DesiredNetwork {
            network_id: "net-active-stopped".into(),
            localport_name: "lp-2".into(),
            mac: "fa:16:3e:00:00:02".into(),
            cidrs: vec![],
        },
    ];
    let existing = vec![
        SidecarStatus { network_id: "net-active-running".into(), running: true },
        SidecarStatus { network_id: "net-active-stopped".into(), running: false },
        SidecarStatus { network_id: "net-removed-running".into(), running: true },
        SidecarStatus { network_id: "net-removed-stopped".into(), running: false },
        SidecarStatus { network_id: "net-removed-stopped".into(), running: false },
        SidecarStatus { network_id: "net-removed-running".into(), running: false },
    ];
    assert_eq!(
        compute_stopped_stale_sidecars(&desired, &existing),
        vec!["net-removed-stopped"]
    );
}

#[tokio::test]
async fn reconcile_once_reaps_stopped_stale_sidecars_without_touching_active_networks() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_dir = dir.path().join("ovn-metadata-proxy");
    let pid_dir = dir.path().join("pids");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::write(cfg_dir.join("net-dead-stopped.conf"), "stale").unwrap();

    let desired = vec![
        DesiredNetwork {
            network_id: "net-keep".into(),
            localport_name: "lp-keep".into(),
            mac: "fa:16:3e:00:00:01".into(),
            cidrs: vec!["10.0.0.2/24".into()],
        },
        DesiredNetwork {
            network_id: "net-restart".into(),
            localport_name: "lp-restart".into(),
            mac: "fa:16:3e:00:00:02".into(),
            cidrs: vec!["10.0.1.2/24".into()],
        },
    ];

    let exec = FakeExecutor::default();
    let sidecars = FakeSidecars {
        initial: vec![
            SidecarStatus { network_id: "net-keep".into(), running: true },
            SidecarStatus { network_id: "net-restart".into(), running: false },
            SidecarStatus { network_id: "net-dead-running".into(), running: true },
            SidecarStatus { network_id: "net-dead-stopped".into(), running: false },
            SidecarStatus { network_id: "../bad".into(), running: false },
        ],
        started: Mutex::new(Vec::new()),
        removed: Mutex::new(Vec::new()),
    };

    let rep = reconcile_once(
        &desired,
        &cfg_dir,
        &pid_dir,
        "/var/lib/neutron/kolla/metadata_proxy",
        2,
        &exec,
        &sidecars,
    )
    .await
    .unwrap();

    assert_eq!(rep.provisioned, 1);
    assert_eq!(rep.torn_down, 2);
    assert_eq!(rep.reaped_stopped, 1);
    assert_eq!(*exec.provisioned.lock().unwrap(), vec!["net-restart"]);
    assert_eq!(
        *sidecars.removed.lock().unwrap(),
        vec!["net-dead-running", "net-dead-stopped"]
    );
    assert_eq!(
        *exec.torn_down.lock().unwrap(),
        vec!["net-dead-running", "net-dead-stopped"]
    );
    assert!(!cfg_dir.join("net-dead-stopped.conf").exists());
    assert!(cfg_dir.join("net-restart.conf").exists());
}
