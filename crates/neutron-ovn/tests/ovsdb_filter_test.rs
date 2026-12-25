use neutron_ovn::ovsdb::OvsdbClient;
use serde_json::json;

#[test]
fn filters_port_bindings_by_network_name_and_ip_and_optional_mac() {
    let bindings = vec![
        json!({
            "logical_port": "p1",
            "mac": "fa:16:3e:24:64:0c 10.0.0.94",
            "external_ids": [
                "map",
                [
                    ["neutron:network_name", "neutron-net-1"],
                    ["neutron:device_id", "vm-1"],
                    ["neutron:project_id", "proj-1"]
                ]
            ]
        }),
        json!({
            "logical_port": "p2",
            "mac": ["set", ["fa:16:3e:aa:bb:cc 10.0.0.5 10.0.0.6"]],
            "external_ids": [
                "map",
                [
                    ["neutron:network_id", "net-2"],
                    ["neutron:device_id", "vm-2"],
                    ["neutron:project_id", "proj-2"]
                ]
            ]
        }),
    ];

    let m1 = OvsdbClient::filter_port_bindings_by_network_ip(&bindings, "net-1", "10.0.0.94", None);
    assert_eq!(m1.len(), 1);
    assert_eq!(m1[0]["logical_port"], "p1");

    let m1_mac = OvsdbClient::filter_port_bindings_by_network_ip(
        &bindings,
        "net-1",
        "10.0.0.94",
        Some("FA:16:3E:24:64:0C"),
    );
    assert_eq!(m1_mac.len(), 1);

    let m1_wrong_mac = OvsdbClient::filter_port_bindings_by_network_ip(
        &bindings,
        "net-1",
        "10.0.0.94",
        Some("00:00:00:00:00:01"),
    );
    assert!(m1_wrong_mac.is_empty());

    let m2 = OvsdbClient::filter_port_bindings_by_network_ip(&bindings, "net-2", "10.0.0.6", None);
    assert_eq!(m2.len(), 1);
    assert_eq!(m2[0]["logical_port"], "p2");

    assert!(OvsdbClient::filter_port_bindings_by_network_ip(&bindings, "net-1", "10.0.0.6", None).is_empty());
}
