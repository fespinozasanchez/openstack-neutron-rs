use neutron_ovn::ovsdb::{ovsdb_map, ovsdb_map_get, ovsdb_set};
use neutron_ovn::{
    LiveOvnClient, NoopOvnBackend, OvnBackend, OvnDefaultRouteSpec, OvnPortSpec,
    OvnRouterGatewaySpec, OvnRouterInterfaceSpec, OvnStaticRouteSpec,
};
use serde_json::json;

#[test]
fn ovsdb_map_and_naming_helpers_match_neutron_ovn_conventions() {
    let m = ovsdb_map(&[("neutron:network_name", "net1"), ("k2", "v2")]);
    assert_eq!(ovsdb_map_get(&m, "neutron:network_name"), Some("net1"));
    assert_eq!(ovsdb_map_get(&m, "k2"), Some("v2"));
    assert_eq!(ovsdb_map_get(&m, "missing"), None);

    let s = ovsdb_set(vec![json!("a"), json!("b")]);
    assert_eq!(s, json!(["set", ["a", "b"]]));

    assert_eq!(LiveOvnClient::ovn_ls_name("abc"), "neutron-abc");
    assert_eq!(LiveOvnClient::ovn_lr_name("r1"), "neutron-r1");
    assert_eq!(LiveOvnClient::ovn_pg_name("a-b-c"), "pg_a_b_c");
    assert_eq!(LiveOvnClient::ovn_as_name("g-1"), "ag_g_1_ip4");
}

#[tokio::test]
async fn noop_ovn_backend_succeeds() {
    let ovn = NoopOvnBackend;
    assert!(ovn.health_check().await.is_ok());
    assert!(ovn.list_sb_agents().await.unwrap().is_empty());
}

#[test]
fn build_port_external_ids_includes_all_neutron_fields() {
    let spec = OvnPortSpec {
        port_id: "port-1".into(),
        network_id: "net-1".into(),
        mac_address: "fa:16:3e:00:00:01".into(),
        ip_addresses: vec!["198.51.100.10".into(), "2001:db8::10".into()],
        subnet_ids: vec!["sub-v4".into(), "sub-v6".into()],
        cidrs: vec!["198.51.100.10/24".into(), "2001:db8::10/64".into()],
        project_id: "proj-abc".into(),
        revision_number: 7,
        port_security_enabled: true,
        allowed_address_pairs: vec![
            ("10.242.0.83".into(), None),
            ("10.242.0.99".into(), Some("fa:16:3e:aa:bb:cc".into())),
        ],
        host_id: Some("compute-1".into()),
        device_owner: "compute:nova".into(),
        device_id: "inst-1".into(),
        security_group_ids: vec!["sg-1".into(), "sg-2".into()],
        parent_port_id: None,
        vlan_tag: None,
        admin_state_up: true,
    };

    let ext_ids = LiveOvnClient::build_port_external_ids(&spec);
    assert_eq!(
        ovsdb_map_get(&ext_ids, "neutron:cidrs"),
        Some("198.51.100.10/24 2001:db8::10/64")
    );
    assert_eq!(ovsdb_map_get(&ext_ids, "neutron:device_id"), Some("inst-1"));
    assert_eq!(
        ovsdb_map_get(&ext_ids, "neutron:device_owner"),
        Some("compute:nova")
    );
    assert_eq!(
        ovsdb_map_get(&ext_ids, "neutron:host_id"),
        Some("compute-1")
    );
    assert_eq!(
        ovsdb_map_get(&ext_ids, "neutron:network_name"),
        Some("neutron-net-1")
    );
    assert_eq!(
        ovsdb_map_get(&ext_ids, "neutron:project_id"),
        Some("proj-abc")
    );
    assert_eq!(
        ovsdb_map_get(&ext_ids, "neutron:revision_number"),
        Some("7")
    );
    assert_eq!(
        ovsdb_map_get(&ext_ids, "neutron:security_group_ids"),
        Some("sg-1 sg-2")
    );
    assert_eq!(
        ovsdb_map_get(&ext_ids, "neutron:vnic_type"),
        Some("normal")
    );
}

#[test]
fn match_dhcp_options_uuids_separates_v4_and_v6() {
    let rows = vec![
        json!({
            "_uuid": ["uuid", "99999999-9999-9999-9999-999999999999"],
            "cidr": "10.99.0.0/24",
            "external_ids": ovsdb_map(&[("subnet_id", "sub-other-v4")])
        }),
        json!({
            "_uuid": ["uuid", "11111111-1111-1111-1111-111111111111"],
            "cidr": "2001:db8::/64",
            "external_ids": ovsdb_map(&[("subnet_id", "sub-v6")])
        }),
        json!({
            "_uuid": ["uuid", "22222222-2222-2222-2222-222222222222"],
            "cidr": "198.51.100.0/24",
            "external_ids": ovsdb_map(&[("subnet_id", "sub-v4")])
        }),
    ];

    let (v4, v6) = LiveOvnClient::match_dhcp_options_uuids(
        &rows,
        &["sub-v6".to_string(), "sub-v4".to_string()],
    );
    assert_eq!(
        v4,
        Some(json!(["uuid", "22222222-2222-2222-2222-222222222222"]))
    );
    assert_eq!(
        v6,
        Some(json!(["uuid", "11111111-1111-1111-1111-111111111111"]))
    );

    let (only_v4, no_v6) =
        LiveOvnClient::match_dhcp_options_uuids(&rows, &["sub-v4".to_string()]);
    assert_eq!(
        only_v4,
        Some(json!(["uuid", "22222222-2222-2222-2222-222222222222"]))
    );
    assert_eq!(no_v6, None);
}

#[tokio::test]
async fn noop_backend_accepts_subnet_dhcp_and_fip_specs() {
    let backend = NoopOvnBackend;
    backend
        .sync_subnet_dhcp(&neutron_ovn::OvnSubnetDhcpSpec {
            subnet_id: "sub-1".to_string(),
            network_id: "net-1".to_string(),
            cidr: "198.51.100.0/24".to_string(),
            ip_version: 4,
            gateway_ip: Some("198.51.100.1".to_string()),
            metadata_ip: Some("198.51.100.2".to_string()),
            enable_dhcp: true,
            dns_nameservers: vec!["198.51.100.2".to_string()],
            host_routes: vec![],
            mtu: Some(1500),
            revision_number: 1,
            port_ids: vec!["port-1".to_string()],
        })
        .await
        .unwrap();
    backend.sync_subnet_dhcp_delete("sub-1").await.unwrap();
    backend
        .sync_floatingip_associate(&neutron_ovn::OvnFloatingIpSpec {
            fip_id: "fip-1".to_string(),
            router_id: "rtr-1".to_string(),
            network_id: "ext-1".to_string(),
            floating_ip: "203.0.113.10".to_string(),
            fixed_ip: "198.51.100.10".to_string(),
            port_id: "port-1".to_string(),
            external_mac: Some("fa:16:3e:aa:bb:cc".to_string()),
            revision_number: 1,
        })
        .await
        .unwrap();
}

#[test]
fn build_network_update_ops_sets_external_ids() {
    let ops = LiveOvnClient::build_network_update_ops("net-1", "renamed-net", 4);
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0]["op"], "update");
    assert_eq!(ops[0]["table"], "Logical_Switch");
    assert_eq!(ops[0]["where"], json!([["name", "==", "neutron-net-1"]]));
    let ext = &ops[0]["row"]["external_ids"];
    assert_eq!(ovsdb_map_get(ext, "neutron:network_name"), Some("renamed-net"));
    assert_eq!(ovsdb_map_get(ext, "neutron:revision_number"), Some("4"));
}

#[test]
fn build_router_interface_add_ops_creates_lrp_and_peer_lsp() {
    assert_eq!(LiveOvnClient::ovn_lrp_name("port-9"), "lrp-port-9");
    let spec = OvnRouterInterfaceSpec {
        router_id: "rtr-1".into(),
        port_id: "port-9".into(),
        network_id: "net-1".into(),
        mac_address: "fa:16:3e:11:22:33".into(),
        networks: vec!["192.168.10.1/24".into()],
        revision_number: 3,
    };
    let ops = LiveOvnClient::build_router_interface_add_ops(&spec);
    assert_eq!(ops.len(), 4);
    assert_eq!(ops[0]["table"], "Logical_Router_Port");
    assert_eq!(ops[0]["row"]["name"], "lrp-port-9");
    assert_eq!(ops[0]["row"]["mac"], "fa:16:3e:11:22:33");
    assert_eq!(ops[0]["row"]["networks"], ovsdb_set(vec![json!("192.168.10.1/24")]));
    assert_eq!(ops[1]["table"], "Logical_Router");
    assert_eq!(ops[1]["where"], json!([["name", "==", "neutron-rtr-1"]]));
    assert_eq!(ops[2]["table"], "Logical_Switch_Port");
    assert_eq!(ops[2]["row"]["name"], "port-9");
    assert_eq!(ops[2]["row"]["type"], "router");
    assert_eq!(
        ovsdb_map_get(&ops[2]["row"]["options"], "router-port"),
        Some("lrp-port-9")
    );
    assert_eq!(ops[3]["table"], "Logical_Switch");
    assert_eq!(ops[3]["where"], json!([["name", "==", "neutron-net-1"]]));
}

#[test]
fn select_gateway_chassis_names_filters_sorts_and_caps() {
    let rows = vec![
        json!({
            "name": "worker-1",
            "other_config": ovsdb_map(&[("ovn-cms-options", "")])
        }),
        json!({
            "name": "gw-z",
            "other_config": ovsdb_map(&[("ovn-cms-options", "enable-chassis-as-gw,availability-zones=az1")])
        }),
        json!({
            "name": "gw-a",
            "other_config": ovsdb_map(&[("ovn-cms-options", "enable-chassis-as-gw")])
        }),
        json!({
            "name": "gw-b",
            "other_config": ovsdb_map(&[("ovn-cms-options", "foo,enable-chassis-as-gw")])
        }),
        json!({
            "name": "gw-c",
            "other_config": ovsdb_map(&[("ovn-cms-options", "enable-chassis-as-gw")])
        }),
        json!({
            "name": "gw-d",
            "other_config": ovsdb_map(&[("ovn-cms-options", "enable-chassis-as-gw")])
        }),
        json!({
            "name": "gw-e",
            "other_config": ovsdb_map(&[("ovn-cms-options", "enable-chassis-as-gw")])
        }),
        json!({
            "name": "not-gw",
            "other_config": ovsdb_map(&[("ovn-cms-options", "enable-chassis-as-gw-extra")])
        }),
    ];
    let selected = LiveOvnClient::select_gateway_chassis_names(&rows);
    assert_eq!(selected, vec!["gw-a", "gw-b", "gw-c", "gw-d", "gw-e"]);
}

#[test]
fn build_router_gateway_set_ops_respects_enable_snat() {
    let mut spec = OvnRouterGatewaySpec {
        router_id: "rtr-1".into(),
        port_id: "gw-1".into(),
        network_id: "ext-1".into(),
        mac_address: "fa:16:3e:aa:bb:cc".into(),
        networks: vec!["203.0.113.5/24".into()],
        subnet_ids: vec!["ext-sub-1".into()],
        external_ip: Some("203.0.113.5".into()),
        snat_cidrs: vec!["192.168.10.0/24".into()],
        enable_snat: true,
        gateway_chassis_names: vec!["igris".into(), "tusk".into(), "tank".into()],
        gateway_mtu: Some(1442),
        reside_on_redirect_chassis: true,
        default_routes: vec![OvnDefaultRouteSpec {
            ip_prefix: "0.0.0.0/0".into(),
            nexthop: "203.0.113.1".into(),
            subnet_id: "ext-sub-1".into(),
        }],
        revision_number: 5,
    };
    let ops_snat = LiveOvnClient::build_router_gateway_set_ops(&spec);
    // 3 Gateway_Chassis + 2 LRP + 2 LSP + 2 default route + 2 SNAT = 11 ops
    assert_eq!(ops_snat.len(), 11);

    // Gateway_Chassis rows descending priorities 3, 2, 1
    assert_eq!(ops_snat[0]["table"], "Gateway_Chassis");
    assert_eq!(ops_snat[0]["row"]["name"], "lrp-gw-1_igris");
    assert_eq!(ops_snat[0]["row"]["chassis_name"], "igris");
    assert_eq!(ops_snat[0]["row"]["priority"], 3);
    assert_eq!(ops_snat[1]["row"]["priority"], 2);
    assert_eq!(ops_snat[2]["row"]["priority"], 1);

    // LRP options & external_ids
    let lrp = &ops_snat[3]["row"];
    assert_eq!(ovsdb_map_get(&lrp["options"], "gateway_mtu"), Some("1442"));
    assert_eq!(
        ovsdb_map_get(&lrp["options"], "reside-on-redirect-chassis"),
        Some("true")
    );
    assert_eq!(ovsdb_map_get(&lrp["external_ids"], "neutron:is_ext_gw"), Some("True"));
    assert_eq!(
        ovsdb_map_get(&lrp["external_ids"], "neutron:subnet_ids"),
        Some("ext-sub-1")
    );
    assert_eq!(
        lrp["gateway_chassis"],
        ovsdb_set(vec![
            json!(["named-uuid", "gwc_0"]),
            json!(["named-uuid", "gwc_1"]),
            json!(["named-uuid", "gwc_2"]),
        ])
    );

    // LSP options & external_ids
    let lsp = &ops_snat[5]["row"];
    assert_eq!(
        ovsdb_map_get(&lsp["options"], "exclude-lb-vips-from-garp"),
        Some("true")
    );
    assert_eq!(ovsdb_map_get(&lsp["options"], "nat-addresses"), Some("router"));
    assert_eq!(ovsdb_map_get(&lsp["options"], "router-port"), Some("lrp-gw-1"));
    assert_eq!(
        ovsdb_map_get(&lsp["external_ids"], "neutron:device_owner"),
        Some("network:router_gateway")
    );
    assert_eq!(ovsdb_map_get(&lsp["external_ids"], "neutron:device_id"), Some("rtr-1"));

    // Default route
    let dr = &ops_snat[7]["row"];
    assert_eq!(ops_snat[7]["table"], "Logical_Router_Static_Route");
    assert_eq!(dr["ip_prefix"], "0.0.0.0/0");
    assert_eq!(dr["nexthop"], "203.0.113.1");
    assert_eq!(ovsdb_map_get(&dr["external_ids"], "neutron:is_ext_gw"), Some("true"));
    assert_eq!(ovsdb_map_get(&dr["external_ids"], "neutron:subnet_id"), Some("ext-sub-1"));

    // SNAT rule
    assert_eq!(ops_snat[9]["table"], "NAT");
    assert_eq!(ops_snat[9]["row"]["type"], "snat");
    assert_eq!(ops_snat[9]["row"]["external_ip"], "203.0.113.5");
    assert_eq!(ops_snat[9]["row"]["logical_ip"], "192.168.10.0/24");

    spec.enable_snat = false;
    let ops_no_snat = LiveOvnClient::build_router_gateway_set_ops(&spec);
    assert_eq!(ops_no_snat.len(), 9);
}

#[test]
fn build_dhcp_classless_static_routes_includes_metadata_and_default_route() {
    let csr = LiveOvnClient::build_dhcp_classless_static_routes(
        Some("10.251.10.1"),
        Some("10.251.10.2"),
        &[],
    );
    assert_eq!(
        csr.as_deref(),
        Some("{169.254.169.254/32,10.251.10.2, 0.0.0.0/0,10.251.10.1}")
    );
    let custom = LiveOvnClient::build_dhcp_classless_static_routes(
        Some("10.251.10.1"),
        Some("10.251.10.2"),
        &[("10.99.0.0/16".into(), "10.251.10.254".into())],
    );
    assert_eq!(
        custom.as_deref(),
        Some("{169.254.169.254/32,10.251.10.2, 10.99.0.0/16,10.251.10.254, 0.0.0.0/0,10.251.10.1}")
    );
    let none = LiveOvnClient::build_dhcp_classless_static_routes(None, None, &[]);
    assert_eq!(none, None);
}

#[test]
fn build_router_gateway_options_ops_sets_mtu_and_redirect() {
    let ops = LiveOvnClient::build_router_gateway_options_ops("gw-9", Some(1442), true);
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0]["op"], "update");
    assert_eq!(ops[0]["table"], "Logical_Router_Port");
    assert_eq!(ops[0]["where"], json!([["name", "==", "lrp-gw-9"]]));
    assert_eq!(
        ovsdb_map_get(&ops[0]["row"]["options"], "gateway_mtu"),
        Some("1442")
    );
    assert_eq!(
        ovsdb_map_get(&ops[0]["row"]["options"], "reside-on-redirect-chassis"),
        Some("true")
    );
}

#[test]
fn build_snat_add_and_remove_ops_scope_to_router_and_cidr() {
    let add_ops = LiveOvnClient::build_snat_add_ops("rtr-1", "203.0.113.5", "10.251.10.0/24");
    assert_eq!(add_ops.len(), 2);
    assert_eq!(add_ops[0]["table"], "NAT");
    assert_eq!(add_ops[0]["row"]["type"], "snat");
    assert_eq!(add_ops[0]["row"]["external_ip"], "203.0.113.5");
    assert_eq!(add_ops[0]["row"]["logical_ip"], "10.251.10.0/24");
    assert_eq!(
        ovsdb_map_get(&add_ops[0]["row"]["external_ids"], "neutron:router_name"),
        Some("neutron-rtr-1")
    );

    let existing = vec![
        json!({
            "_uuid": ["uuid", "snat-match"],
            "logical_ip": "10.251.10.0/24",
            "external_ids": ovsdb_map(&[("neutron:router_name", "neutron-rtr-1")])
        }),
        json!({
            "_uuid": ["uuid", "snat-other-cidr"],
            "logical_ip": "10.252.10.0/24",
            "external_ids": ovsdb_map(&[("neutron:router_name", "neutron-rtr-1")])
        }),
        json!({
            "_uuid": ["uuid", "snat-other-router"],
            "logical_ip": "10.251.10.0/24",
            "external_ids": ovsdb_map(&[("neutron:router_name", "neutron-rtr-2")])
        }),
    ];
    let rm_ops = LiveOvnClient::build_snat_remove_ops("rtr-1", &existing, "10.251.10.0/24");
    assert_eq!(rm_ops.len(), 2);
    assert_eq!(rm_ops[1]["op"], "delete");
    assert_eq!(rm_ops[1]["where"], json!([["_uuid", "==", ["uuid", "snat-match"]]]));
}

#[test]
fn build_static_route_ops_reconciles_add_keep_and_delete() {
    let existing = vec![
        json!({
            "_uuid": ["uuid", "aaaa-1111"],
            "ip_prefix": "10.1.0.0/16",
            "nexthop": "192.168.10.254",
            "external_ids": ovsdb_map(&[("neutron:router_name", "neutron-rtr-1")])
        }),
        json!({
            "_uuid": ["uuid", "bbbb-2222"],
            "ip_prefix": "10.2.0.0/16",
            "nexthop": "192.168.10.253",
            "external_ids": ovsdb_map(&[("neutron:router_name", "neutron-rtr-1")])
        }),
        json!({
            "_uuid": ["uuid", "cccc-3333"],
            "ip_prefix": "10.9.0.0/16",
            "nexthop": "192.168.99.1",
            "external_ids": ovsdb_map(&[("neutron:router_name", "neutron-other")])
        }),
        json!({
            "_uuid": ["uuid", "dddd-4444"],
            "ip_prefix": "0.0.0.0/0",
            "nexthop": "203.0.113.1",
            "external_ids": ovsdb_map(&[
                ("neutron:router_name", "neutron-rtr-1"),
                ("neutron:is_ext_gw", "true")
            ])
        }),
    ];
    let desired = vec![
        OvnStaticRouteSpec {
            destination: "10.1.0.0/16".into(),
            nexthop: "192.168.10.254".into(),
        },
        OvnStaticRouteSpec {
            destination: "10.3.0.0/16".into(),
            nexthop: "192.168.10.252".into(),
        },
    ];
    let ops = LiveOvnClient::build_static_route_ops("rtr-1", &existing, &desired);
    // 2 ops to delete bbbb-2222 + 2 ops to insert 10.3.0.0/16; aaaa-1111 kept, cccc-3333 ignored
    assert_eq!(ops.len(), 4);
    assert_eq!(ops[0]["op"], "mutate");
    assert_eq!(ops[1]["op"], "delete");
    assert_eq!(ops[1]["table"], "Logical_Router_Static_Route");
    assert_eq!(ops[1]["where"], json!([["_uuid", "==", ["uuid", "bbbb-2222"]]]));
    assert_eq!(ops[2]["op"], "insert");
    assert_eq!(ops[2]["table"], "Logical_Router_Static_Route");
    assert_eq!(ops[2]["row"]["ip_prefix"], "10.3.0.0/16");
    assert_eq!(ops[2]["row"]["nexthop"], "192.168.10.252");
    assert_eq!(ops[3]["op"], "mutate");
}

#[tokio::test]
async fn noop_backend_accepts_router_and_network_sync_methods() {
    let backend = NoopOvnBackend;
    backend
        .sync_network_update("net-1", "updated", 2)
        .await
        .unwrap();
    backend
        .sync_router_interface_add(&OvnRouterInterfaceSpec {
            router_id: "rtr-1".into(),
            port_id: "port-1".into(),
            network_id: "net-1".into(),
            mac_address: "fa:16:3e:00:00:01".into(),
            networks: vec!["10.0.0.1/24".into()],
            revision_number: 1,
        })
        .await
        .unwrap();
    backend
        .sync_router_interface_remove("rtr-1", "port-1", "net-1")
        .await
        .unwrap();
    backend
        .sync_router_gateway_set(&OvnRouterGatewaySpec {
            router_id: "rtr-1".into(),
            port_id: "gw-1".into(),
            network_id: "ext-1".into(),
            mac_address: "fa:16:3e:00:00:02".into(),
            networks: vec!["203.0.113.10/24".into()],
            subnet_ids: vec!["ext-sub-1".into()],
            external_ip: Some("203.0.113.10".into()),
            snat_cidrs: vec!["10.0.0.0/24".into()],
            enable_snat: true,
            gateway_chassis_names: vec!["igris".into()],
            gateway_mtu: Some(1442),
            reside_on_redirect_chassis: true,
            default_routes: vec![],
            revision_number: 2,
        })
        .await
        .unwrap();
    backend
        .sync_router_snat_add("rtr-1", "203.0.113.10", "10.0.0.0/24")
        .await
        .unwrap();
    backend
        .sync_router_snat_remove("rtr-1", "10.0.0.0/24")
        .await
        .unwrap();
    backend
        .sync_router_gateway_clear("rtr-1", Some("gw-1"), Some("ext-1"))
        .await
        .unwrap();
    backend
        .sync_router_static_routes(
            "rtr-1",
            &[OvnStaticRouteSpec {
                destination: "10.20.0.0/16".into(),
                nexthop: "10.0.0.254".into(),
            }],
        )
        .await
        .unwrap();
}

#[test]
fn build_port_security_includes_allowed_address_pairs() {
    let spec = OvnPortSpec {
        port_id: "vrrp-1".into(),
        network_id: "net-1".into(),
        mac_address: "fa:16:3e:5a:bf:e1".into(),
        ip_addresses: vec!["10.242.0.4".into()],
        subnet_ids: vec!["sub-1".into()],
        cidrs: vec!["10.242.0.4/24".into()],
        project_id: "proj-1".into(),
        revision_number: 1,
        port_security_enabled: true,
        allowed_address_pairs: vec![
            ("10.242.0.83".into(), None),
            ("10.242.0.99".into(), Some("fa:16:3e:aa:bb:cc".into())),
        ],
        host_id: Some("kaisel".into()),
        device_owner: "compute:nova".into(),
        device_id: "amp-1".into(),
        security_group_ids: vec![],
        parent_port_id: None,
        vlan_tag: None,
        admin_state_up: true,
    };
    let ps = LiveOvnClient::build_port_security(&spec);
    let ps_str = ps.to_string();
    assert!(ps_str.contains("fa:16:3e:5a:bf:e1 10.242.0.4"));
    assert!(ps_str.contains("fa:16:3e:5a:bf:e1 10.242.0.83"));
    assert!(ps_str.contains("fa:16:3e:aa:bb:cc 10.242.0.99"));
}
