use neutron_ovn::ovsdb::{ovsdb_map, ovsdb_map_get, ovsdb_set};
use neutron_ovn::{LiveOvnClient, NoopOvnBackend, OvnBackend, OvnPortSpec};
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
    assert_eq!(LiveOvnClient::ovn_as_name("g-1"), "as_v4_g_1");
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
