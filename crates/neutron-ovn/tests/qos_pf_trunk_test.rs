use neutron_ovn::ovsdb::{ovsdb_map, ovsdb_map_get};
use neutron_ovn::{
    OVN_QOS_DEFAULT_RULE_PRIORITY, OVN_QOS_FIP_RULE_PRIORITY, OvnFipQosSpec, OvnPortQosSpec,
    OvnPortForwardingSpec, OvnQosBandwidthLimitRule, OvnQosDscpRule, OvnQosMinBandwidthRule,
    OvnQosRuleSet, OvnRouterGwQosSpec, OvnSubPortSpec, PORT_FORWARDING_PLUGIN,
    TRUNK_SUBPORT_OWNER, build_fip_qos_sync_ops, build_lsp_qos_options,
    build_port_forwarding_delete_ops, build_port_forwarding_upsert_ops, build_port_qos_sync_ops,
    build_qos_row, build_qos_row_with_match, build_qos_rule_match, build_router_gw_qos_sync_ops,
    build_trunk_subports_attach_ops, build_trunk_subports_detach_ops,
    expand_port_forwarding_vips, format_endpoint, merge_lsp_qos_options, normalize_pf_protocol,
    ovn_qos_direction, pf_lb_name, pf_value_to_ovn_spec, qos_rules_from_policy_json,
    validate_dscp_mark, validate_subport_spec,
};
use serde_json::json;

// ============================================================================
// QoS Tests
// ============================================================================

#[test]
fn qos_rule_set_is_empty_checks_all_three_rule_types() {
    assert!(OvnQosRuleSet::default().is_empty());
    assert!(
        !OvnQosRuleSet {
            bandwidth_limits: vec![OvnQosBandwidthLimitRule {
                max_kbps: 1000,
                max_burst_kbps: None,
                direction: "egress".into(),
            }],
            ..Default::default()
        }
        .is_empty()
    );
    assert!(
        !OvnQosRuleSet {
            dscp_marks: vec![OvnQosDscpRule { dscp_mark: 16 }],
            ..Default::default()
        }
        .is_empty()
    );
    assert!(
        !OvnQosRuleSet {
            min_bandwidths: vec![OvnQosMinBandwidthRule {
                min_kbps: 500,
                direction: "egress".into(),
            }],
            ..Default::default()
        }
        .is_empty()
    );
}

#[test]
fn qos_direction_and_dscp_validation() {
    assert_eq!(ovn_qos_direction("egress").unwrap(), "from-lport");
    assert_eq!(ovn_qos_direction("INGRESS").unwrap(), "to-lport");
    assert_eq!(ovn_qos_direction("  Egress  ").unwrap(), "from-lport");
    assert!(ovn_qos_direction("").is_err());
    assert!(ovn_qos_direction("both").is_err());

    for valid in [0, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 34, 36, 38, 40, 46, 48, 56] {
        assert_eq!(validate_dscp_mark(valid).unwrap(), valid);
    }
    for invalid in [-1, -8, 1, 2, 3, 4, 6, 7, 15, 47, 57, 58, 64] {
        assert!(validate_dscp_mark(invalid).is_err(), "mark {invalid} must fail");
    }
}

#[test]
fn qos_rule_match_covers_egress_ingress_fip_and_errors() {
    assert_eq!(
        build_qos_rule_match("egress", "p-1", None, None).unwrap(),
        "inport == \"p-1\""
    );
    assert_eq!(
        build_qos_rule_match("ingress", "p-1", None, None).unwrap(),
        "outport == \"p-1\""
    );
    assert_eq!(
        build_qos_rule_match("egress", "gw-1", Some("203.0.113.10"), Some("p-vm")).unwrap(),
        "inport == \"gw-1\" && ip4.src == 203.0.113.10 && is_chassis_resident(\"p-vm\")"
    );
    assert_eq!(
        build_qos_rule_match("ingress", "gw-1", Some("203.0.113.10"), Some("p-vm")).unwrap(),
        "outport == \"gw-1\" && ip4.dst == 203.0.113.10 && is_chassis_resident(\"p-vm\")"
    );
    // Missing resident_port ignores partial FIP match
    assert_eq!(
        build_qos_rule_match("egress", "gw-1", Some("203.0.113.10"), Some("   ")).unwrap(),
        "inport == \"gw-1\""
    );
    assert!(build_qos_rule_match("egress", "  ", None, None).is_err());
    assert!(build_qos_rule_match("sideways", "p-1", None, None).is_err());
}

#[test]
fn qos_lsp_options_and_merge_preserve_unrelated_keys() {
    let rules = OvnQosRuleSet {
        bandwidth_limits: vec![
            OvnQosBandwidthLimitRule {
                max_kbps: 5000,
                max_burst_kbps: Some(500),
                direction: "egress".into(),
            },
            OvnQosBandwidthLimitRule {
                max_kbps: 9999,
                max_burst_kbps: None,
                direction: "ingress".into(),
            },
        ],
        dscp_marks: vec![],
        min_bandwidths: vec![OvnQosMinBandwidthRule {
            min_kbps: 1000,
            direction: "egress".into(),
        }],
    };
    let opts = build_lsp_qos_options(&rules).unwrap();
    assert_eq!(
        opts,
        vec![
            ("qos_max_rate".into(), "5000000".into()),
            ("qos_burst".into(), "500000".into()),
            ("qos_min_rate".into(), "1000000".into()),
        ]
    );

    // Zero max_kbps, zero min_kbps, and zero burst (burst omitted, rates kept as "0")
    let zero_rules = OvnQosRuleSet {
        bandwidth_limits: vec![OvnQosBandwidthLimitRule {
            max_kbps: 0,
            max_burst_kbps: Some(0),
            direction: "egress".into(),
        }],
        min_bandwidths: vec![OvnQosMinBandwidthRule {
            min_kbps: 0,
            direction: "egress".into(),
        }],
        ..Default::default()
    };
    assert_eq!(
        build_lsp_qos_options(&zero_rules).unwrap(),
        vec![
            ("qos_max_rate".into(), "0".into()),
            ("qos_min_rate".into(), "0".into()),
        ]
    );

    // Negative values fail loudly
    assert!(
        build_lsp_qos_options(&OvnQosRuleSet {
            bandwidth_limits: vec![OvnQosBandwidthLimitRule {
                max_kbps: -1,
                max_burst_kbps: None,
                direction: "egress".into(),
            }],
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        build_lsp_qos_options(&OvnQosRuleSet {
            min_bandwidths: vec![OvnQosMinBandwidthRule {
                min_kbps: -5,
                direction: "egress".into(),
            }],
            ..Default::default()
        })
        .is_err()
    );

    let existing = ovsdb_map(&[
        ("requested-chassis", "hv-1"),
        ("qos_max_rate", "100"),
        ("qos_burst", "50"),
        ("qos_min_rate", "10"),
    ]);
    let merged = merge_lsp_qos_options(&existing, &[("qos_max_rate".into(), "2000000".into())]);
    assert_eq!(
        merged,
        vec![
            ("qos_max_rate".into(), "2000000".into()),
            ("requested-chassis".into(), "hv-1".into()),
        ]
    );
}

#[test]
fn qos_row_combines_bw_and_dscp_and_sets_priority() {
    assert!(build_qos_row("egress", "p-1", None, None, None, None).unwrap().is_none());

    let bw = OvnQosBandwidthLimitRule {
        max_kbps: 10000,
        max_burst_kbps: Some(2000),
        direction: "egress".into(),
    };
    let dscp = OvnQosDscpRule { dscp_mark: 46 };
    let row = build_qos_row("egress", "p-1", Some(&bw), Some(&dscp), None, None)
        .unwrap()
        .unwrap();
    assert_eq!(row["direction"], "from-lport");
    assert_eq!(row["priority"], OVN_QOS_DEFAULT_RULE_PRIORITY);
    assert_eq!(row["match"], "inport == \"p-1\"");
    assert_eq!(row["bandwidth"], json!(["map", [["rate", 10000], ["burst", 2000]]]));
    assert_eq!(row["action"], json!(["map", [["dscp", 46]]]));
    assert_eq!(ovsdb_map_get(&row["external_ids"], "neutron:port_id"), Some("p-1"));

    let fip_row = build_qos_row("ingress", "gw-1", Some(&bw), None, Some("fip-9"), Some("r-1"))
        .unwrap()
        .unwrap();
    assert_eq!(fip_row["priority"], OVN_QOS_FIP_RULE_PRIORITY);
    assert_eq!(fip_row["direction"], "to-lport");
    assert_eq!(ovsdb_map_get(&fip_row["external_ids"], "neutron:fip_id"), Some("fip-9"));

    let rtr_row = build_qos_row("egress", "gw-1", Some(&bw), None, None, Some("r-1"))
        .unwrap()
        .unwrap();
    assert_eq!(ovsdb_map_get(&rtr_row["external_ids"], "neutron:router_id"), Some("r-1"));

    // Zero rate succeeds and zero burst is omitted
    let bw_zero = OvnQosBandwidthLimitRule {
        max_kbps: 0,
        max_burst_kbps: Some(0),
        direction: "egress".into(),
    };
    let zero_row = build_qos_row("egress", "p-1", Some(&bw_zero), None, None, None)
        .unwrap()
        .unwrap();
    assert_eq!(zero_row["bandwidth"], json!(["map", [["rate", 0]]]));

    // Negative max_kbps fails loudly
    let bw_neg = OvnQosBandwidthLimitRule {
        max_kbps: -1,
        max_burst_kbps: None,
        direction: "egress".into(),
    };
    assert!(build_qos_row("egress", "p-1", Some(&bw_neg), None, None, None).is_err());
}

#[test]
fn port_qos_sync_ops_handles_virtual_and_physical_networks() {
    let existing_qos = vec![
        json!({
            "_uuid": ["uuid", "q-own"],
            "external_ids": ["map", [["neutron:port_id", "p-1"]]]
        }),
        json!({
            "_uuid": ["uuid", "q-other"],
            "external_ids": ["map", [["neutron:port_id", "p-other"]]]
        }),
    ];

    // Virtual network: clears stale LSP qos_* options and inserts egress+ingress QoS rows.
    let spec_virt = OvnPortQosSpec {
        port_id: "p-1".into(),
        network_id: "n-1".into(),
        is_physical_network: false,
        rules: OvnQosRuleSet {
            bandwidth_limits: vec![
                OvnQosBandwidthLimitRule {
                    max_kbps: 4000,
                    max_burst_kbps: Some(400),
                    direction: "egress".into(),
                },
                OvnQosBandwidthLimitRule {
                    max_kbps: 8000,
                    max_burst_kbps: None,
                    direction: "ingress".into(),
                },
            ],
            dscp_marks: vec![OvnQosDscpRule { dscp_mark: 16 }],
            min_bandwidths: vec![],
        },
    };
    let lsp_opts = ovsdb_map(&[("requested-chassis", "hv-1"), ("qos_max_rate", "123")]);
    let ops = build_port_qos_sync_ops(&spec_virt, &existing_qos, &lsp_opts).unwrap();

    // Deletes only q-own (not q-other)
    assert!(ops.iter().any(|op| op["op"] == "delete" && op["table"] == "QoS" && op["where"] == json!([["_uuid", "==", ["uuid", "q-own"]]])));
    assert!(!ops.iter().any(|op| op["where"] == json!([["_uuid", "==", ["uuid", "q-other"]]])));
    // Clears stale qos_max_rate while preserving requested-chassis
    let lsp_upd = ops.iter().find(|op| op["op"] == "update" && op["table"] == "Logical_Switch_Port").unwrap();
    assert_eq!(lsp_upd["row"]["options"], json!(["map", [["requested-chassis", "hv-1"]]]));
    // Inserts both egress (combined bw+dscp) and ingress (bw only)
    let inserts: Vec<_> = ops.iter().filter(|op| op["op"] == "insert" && op["table"] == "QoS").collect();
    assert_eq!(inserts.len(), 2);
    assert_eq!(inserts[0]["row"]["direction"], "from-lport");
    assert_eq!(inserts[0]["row"]["action"], json!(["map", [["dscp", 16]]]));
    assert_eq!(inserts[1]["row"]["direction"], "to-lport");
    assert_eq!(inserts[1]["row"]["action"], json!(["map", []]));

    // Physical network with egress min_bw + ingress bw_limit:
    // egress uses LSP.options (only DSCP in QoS table), while ingress bw_limit still uses QoS table.
    let spec_phys = OvnPortQosSpec {
        port_id: "p-1".into(),
        network_id: "n-phys".into(),
        is_physical_network: true,
        rules: OvnQosRuleSet {
            bandwidth_limits: vec![
                OvnQosBandwidthLimitRule {
                    max_kbps: 20000,
                    max_burst_kbps: Some(2000),
                    direction: "egress".into(),
                },
                OvnQosBandwidthLimitRule {
                    max_kbps: 15000,
                    max_burst_kbps: None,
                    direction: "ingress".into(),
                },
            ],
            dscp_marks: vec![OvnQosDscpRule { dscp_mark: 26 }],
            min_bandwidths: vec![OvnQosMinBandwidthRule {
                min_kbps: 5000,
                direction: "egress".into(),
            }],
        },
    };
    let phys_ops = build_port_qos_sync_ops(&spec_phys, &[], &ovsdb_map(&[("requested-chassis", "hv-2")])).unwrap();
    let lsp_upd2 = phys_ops.iter().find(|op| op["op"] == "update" && op["table"] == "Logical_Switch_Port").unwrap();
    assert_eq!(ovsdb_map_get(&lsp_upd2["row"]["options"], "qos_max_rate"), Some("20000000"));
    assert_eq!(ovsdb_map_get(&lsp_upd2["row"]["options"], "qos_burst"), Some("2000000"));
    assert_eq!(ovsdb_map_get(&lsp_upd2["row"]["options"], "qos_min_rate"), Some("5000000"));
    assert_eq!(ovsdb_map_get(&lsp_upd2["row"]["options"], "requested-chassis"), Some("hv-2"));
    let phys_qos_inserts: Vec<_> = phys_ops.iter().filter(|op| op["op"] == "insert" && op["table"] == "QoS").collect();
    assert_eq!(phys_qos_inserts.len(), 2);
    assert_eq!(phys_qos_inserts[0]["row"]["direction"], "from-lport");
    assert_eq!(phys_qos_inserts[0]["row"]["bandwidth"], json!(["map", []]));
    assert_eq!(phys_qos_inserts[0]["row"]["action"], json!(["map", [["dscp", 26]]]));
    assert_eq!(phys_qos_inserts[1]["row"]["direction"], "to-lport");
    assert_eq!(phys_qos_inserts[1]["row"]["bandwidth"], json!(["map", [["rate", 15000]]]));

    // Virtual network with egress min_bw MUST NOT touch LSP.options (must keep max_bw in QoS table)
    let spec_virt_min = OvnPortQosSpec {
        is_physical_network: false,
        ..spec_phys.clone()
    };
    let virt_min_ops = build_port_qos_sync_ops(&spec_virt_min, &[], &ovsdb_map(&[("requested-chassis", "hv-2")])).unwrap();
    assert!(!virt_min_ops.iter().any(|op| op["op"] == "update" && op["table"] == "Logical_Switch_Port"));
    let virt_min_egress = virt_min_ops.iter().find(|op| op["op"] == "insert" && op["row"]["direction"] == "from-lport").unwrap();
    assert_eq!(virt_min_egress["row"]["bandwidth"], json!(["map", [["rate", 20000], ["burst", 2000]]]));

    // Empty rules with no prior LSP qos options emits only delete for existing row
    let empty_spec = OvnPortQosSpec {
        port_id: "p-1".into(),
        network_id: "n-1".into(),
        is_physical_network: false,
        rules: OvnQosRuleSet::default(),
    };
    let empty_ops = build_port_qos_sync_ops(&empty_spec, &existing_qos, &ovsdb_map(&[])).unwrap();
    assert_eq!(empty_ops.len(), 2); // mutate LS + delete QoS
}

// ============================================================================
// Port Forwarding Tests
// ============================================================================

#[test]
fn pf_protocol_naming_and_endpoint_formatting() {
    assert_eq!(normalize_pf_protocol("tcp").unwrap(), "tcp");
    assert_eq!(normalize_pf_protocol("TCP").unwrap(), "tcp");
    assert_eq!(normalize_pf_protocol("6").unwrap(), "tcp");
    assert_eq!(normalize_pf_protocol("udp").unwrap(), "udp");
    assert_eq!(normalize_pf_protocol("17").unwrap(), "udp");
    assert_eq!(normalize_pf_protocol("sctp").unwrap(), "sctp");
    assert_eq!(normalize_pf_protocol("132").unwrap(), "sctp");
    for bad in ["icmp", "gre", "", "99", "http"] {
        assert!(normalize_pf_protocol(bad).is_err(), "proto {bad} must fail");
    }

    assert_eq!(pf_lb_name("f1", "tcp", None), "pf-floatingip-f1-tcp");
    assert_eq!(pf_lb_name("f1", "udp", Some(8080)), "pf-floatingip-f1-udp-8080");
    assert_eq!(format_endpoint("203.0.113.5", 443), "203.0.113.5:443");
    assert_eq!(format_endpoint("2001:db8::5", 443), "[2001:db8::5]:443");
}

#[test]
fn pf_expand_single_one_to_one_many_to_one_and_invalid_ranges() {
    let base = OvnPortForwardingSpec {
        pf_id: "pf-1".into(),
        floatingip_id: "fip-1".into(),
        floating_ip_address: "203.0.113.10".into(),
        router_id: "r-1".into(),
        internal_port_id: "p-1".into(),
        internal_ip_address: "10.0.0.5".into(),
        internal_port_start: 80,
        internal_port_end: 80,
        external_port_start: 8080,
        external_port_end: 8080,
        protocol: "tcp".into(),
    };

    let single = expand_port_forwarding_vips(&base).unwrap();
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].lb_name, "pf-floatingip-fip-1-tcp");
    assert_eq!(single[0].vip, "203.0.113.10:8080");
    assert_eq!(single[0].backend, "10.0.0.5:80");

    // 1:1 range
    let mut range_1to1 = base.clone();
    range_1to1.external_port_start = 8000;
    range_1to1.external_port_end = 8002;
    range_1to1.internal_port_start = 9000;
    range_1to1.internal_port_end = 9002;
    let exp = expand_port_forwarding_vips(&range_1to1).unwrap();
    assert_eq!(exp.len(), 3);
    assert_eq!(exp[0].lb_name, "pf-floatingip-fip-1-tcp-8000");
    assert_eq!(exp[2].vip, "203.0.113.10:8002");
    assert_eq!(exp[2].backend, "10.0.0.5:9002");

    // M:1 range
    let mut range_mto1 = base.clone();
    range_mto1.external_port_start = 5000;
    range_mto1.external_port_end = 5002;
    range_mto1.internal_port_start = 80;
    range_mto1.internal_port_end = 80;
    let exp_m = expand_port_forwarding_vips(&range_mto1).unwrap();
    assert_eq!(exp_m.len(), 3);
    assert!(exp_m.iter().all(|v| v.backend == "10.0.0.5:80"));

    // Invalid bounds & mismatches
    let mut bad = base.clone();
    bad.external_port_start = 0;
    assert!(expand_port_forwarding_vips(&bad).is_err());

    let mut bad2 = base.clone();
    bad2.external_port_end = 70000;
    assert!(expand_port_forwarding_vips(&bad2).is_err());

    let mut bad3 = base.clone();
    bad3.external_port_start = 9000;
    bad3.external_port_end = 8000;
    assert!(expand_port_forwarding_vips(&bad3).is_err());

    let mut bad4 = base.clone();
    bad4.external_port_start = 8000;
    bad4.external_port_end = 8003;
    bad4.internal_port_start = 9000;
    bad4.internal_port_end = 9001;
    assert!(expand_port_forwarding_vips(&bad4).is_err());
}

#[test]
fn pf_upsert_and_delete_ops_manage_lb_lifecycle() {
    let spec = OvnPortForwardingSpec {
        pf_id: "pf-1".into(),
        floatingip_id: "fip-1".into(),
        floating_ip_address: "203.0.113.10".into(),
        router_id: "r-1".into(),
        internal_port_id: "p-1".into(),
        internal_ip_address: "10.0.0.5".into(),
        internal_port_start: 22,
        internal_port_end: 22,
        external_port_start: 2222,
        external_port_end: 2222,
        protocol: "tcp".into(),
    };
    let switches = vec!["neutron-net-1".to_string()];

    // Insert new LB
    let insert_ops = build_port_forwarding_upsert_ops(&spec, &[], &switches).unwrap();
    assert_eq!(insert_ops[0]["op"], "insert");
    assert_eq!(insert_ops[0]["table"], "Load_Balancer");
    assert_eq!(insert_ops[0]["row"]["name"], "pf-floatingip-fip-1-tcp");
    assert_eq!(
        ovsdb_map_get(&insert_ops[0]["row"]["external_ids"], "neutron:device_owner"),
        Some(PORT_FORWARDING_PLUGIN)
    );
    assert_eq!(insert_ops[1]["table"], "Logical_Router");
    assert_eq!(insert_ops[2]["table"], "Logical_Switch");

    // Update existing LB preserves sibling VIP
    let existing = vec![json!({
        "_uuid": ["uuid", "lb-1"],
        "name": "pf-floatingip-fip-1-tcp",
        "vips": ["map", [["203.0.113.10:80", "10.0.0.5:80"]]]
    })];
    let upd_ops = build_port_forwarding_upsert_ops(&spec, &existing, &switches).unwrap();
    assert_eq!(upd_ops[0]["op"], "update");
    assert_eq!(
        ovsdb_map_get(&upd_ops[0]["row"]["vips"], "203.0.113.10:80"),
        Some("10.0.0.5:80")
    );
    assert_eq!(
        ovsdb_map_get(&upd_ops[0]["row"]["vips"], "203.0.113.10:2222"),
        Some("10.0.0.5:22")
    );

    // Partial delete keeps LB with remaining VIP
    let existing_two = vec![json!({
        "_uuid": ["uuid", "lb-1"],
        "name": "pf-floatingip-fip-1-tcp",
        "vips": ["map", [["203.0.113.10:80", "10.0.0.5:80"], ["203.0.113.10:2222", "10.0.0.5:22"]]]
    })];
    let partial_del = build_port_forwarding_delete_ops(&spec, &existing_two, &switches).unwrap();
    assert_eq!(partial_del.len(), 1);
    assert_eq!(partial_del[0]["op"], "update");
    assert_eq!(
        ovsdb_map_get(&partial_del[0]["row"]["vips"], "203.0.113.10:2222"),
        None
    );

    // Last VIP delete removes LB and detaches from router + switches
    let existing_one = vec![json!({
        "_uuid": ["uuid", "lb-1"],
        "name": "pf-floatingip-fip-1-tcp",
        "vips": ["map", [["203.0.113.10:2222", "10.0.0.5:22"]]]
    })];
    let full_del = build_port_forwarding_delete_ops(&spec, &existing_one, &switches).unwrap();
    assert_eq!(full_del.len(), 3);
    assert_eq!(full_del[0]["table"], "Logical_Router");
    assert_eq!(full_del[1]["table"], "Logical_Switch");
    assert_eq!(full_del[2]["op"], "delete");
    assert_eq!(full_del[2]["table"], "Load_Balancer");
}

// ============================================================================
// Trunk Subport Tests
// ============================================================================

#[test]
fn trunk_subport_validation_attach_and_detach_ops() {
    let valid_sp = OvnSubPortSpec {
        port_id: "sub-1".into(),
        segmentation_type: "vlan".into(),
        segmentation_id: 100,
    };
    assert!(validate_subport_spec(&valid_sp).is_ok());
    assert!(validate_subport_spec(&OvnSubPortSpec { segmentation_id: 1, ..valid_sp.clone() }).is_ok());
    assert!(validate_subport_spec(&OvnSubPortSpec { segmentation_id: 4094, ..valid_sp.clone() }).is_ok());
    assert!(validate_subport_spec(&OvnSubPortSpec { segmentation_id: 0, ..valid_sp.clone() }).is_err());
    assert!(validate_subport_spec(&OvnSubPortSpec { segmentation_id: 4095, ..valid_sp.clone() }).is_err());
    assert!(validate_subport_spec(&OvnSubPortSpec { segmentation_type: "vxlan".into(), ..valid_sp.clone() }).is_err());
    assert!(validate_subport_spec(&OvnSubPortSpec { port_id: " ".into(), ..valid_sp.clone() }).is_err());

    // Attach ops
    let attach = build_trunk_subports_attach_ops("parent-1", &[valid_sp.clone()]).unwrap();
    assert_eq!(attach.len(), 2);
    assert_eq!(attach[0]["row"]["parent_name"], "parent-1");
    assert_eq!(attach[0]["row"]["tag_request"], 100);
    assert_eq!(attach[1]["op"], "mutate");
    assert_eq!(
        ovsdb_map_get(&attach[1]["mutations"][0][2], "neutron:device_owner"),
        Some(TRUNK_SUBPORT_OWNER)
    );
    // Reject self-parent & empty parent
    assert!(build_trunk_subports_attach_ops("sub-1", &[valid_sp.clone()]).is_err());
    assert!(build_trunk_subports_attach_ops("", &[valid_sp.clone()]).is_err());

    // Detach ops
    let detach = build_trunk_subports_detach_ops(&[valid_sp]);
    assert_eq!(detach.len(), 2);
    assert_eq!(detach[0]["row"]["parent_name"], json!(["set", []]));
    assert_eq!(detach[0]["row"]["tag_request"], json!(["set", []]));
    assert_eq!(detach[0]["row"]["up"], false);
    assert_eq!(
        ovsdb_map_get(&detach[1]["mutations"][0][2], "neutron:device_owner"),
        Some("")
    );
}

// ============================================================================
// FIP QoS, Router GW QoS, and Shared Helper Tests
// ============================================================================

#[test]
fn qos_row_with_match_and_shared_rule_helpers() {
    let bw = OvnQosBandwidthLimitRule {
        max_kbps: 2500,
        max_burst_kbps: Some(250),
        direction: "egress".into(),
    };
    let row = build_qos_row_with_match(
        "egress",
        "gw-port-1",
        Some(&bw),
        None,
        Some("fip-1"),
        Some("rtr-1"),
        Some("198.51.100.10"),
        Some("cr-lrp-gw-port-1"),
    )
    .unwrap()
    .unwrap();
    assert_eq!(row["priority"], OVN_QOS_FIP_RULE_PRIORITY);
    assert_eq!(
        row["match"],
        "inport == \"gw-port-1\" && ip4.src == 198.51.100.10 && is_chassis_resident(\"cr-lrp-gw-port-1\")"
    );
    assert_eq!(ovsdb_map_get(&row["external_ids"], "neutron:fip_id"), Some("fip-1"));

    let rules = vec![
        json!({ "type": "bandwidth_limit", "max_kbps": 1000, "max_burst_kbps": 100, "direction": "ingress" }),
        json!({ "type": "dscp_marking", "dscp_mark": 18 }),
        json!({ "type": "minimum_bandwidth", "min_kbps": 300 }),
        json!({ "type": "packet_rate_limit", "max_kpps": 50 }),
    ];
    let parsed = qos_rules_from_policy_json(&rules);
    assert_eq!(parsed.bandwidth_limits.len(), 1);
    assert_eq!(parsed.bandwidth_limits[0].direction, "ingress");
    assert_eq!(parsed.dscp_marks.len(), 1);
    assert_eq!(parsed.min_bandwidths.len(), 1);
    assert_eq!(parsed.min_bandwidths[0].direction, "egress");

    let pf_val = json!({
        "id": "pf-9",
        "internal_port_id": "p-int",
        "internal_ip_address": "10.0.0.9",
        "internal_port": 80,
        "external_port": 8080,
        "protocol": "udp"
    });
    let spec = pf_value_to_ovn_spec(&pf_val, "fip-9", "198.51.100.9", "rtr-9");
    assert_eq!(spec.pf_id, "pf-9");
    assert_eq!(spec.floatingip_id, "fip-9");
    assert_eq!(spec.floating_ip_address, "198.51.100.9");
    assert_eq!(spec.router_id, "rtr-9");
    assert_eq!(spec.internal_port_start, 80);
    assert_eq!(spec.internal_port_end, 80);
    assert_eq!(spec.external_port_start, 8080);
    assert_eq!(spec.external_port_end, 8080);
    assert_eq!(spec.protocol, "udp");
}

#[test]
fn fip_qos_sync_ops_handles_non_dvr_dvr_cleanup_and_validation() {
    let existing = vec![
        json!({
            "_uuid": ["uuid", "q-fip-own"],
            "external_ids": ["map", [["neutron:fip_id", "fip-1"]]]
        }),
        json!({
            "_uuid": ["uuid", "q-fip-other"],
            "external_ids": ["map", [["neutron:fip_id", "fip-other"]]]
        }),
    ];
    let rules = OvnQosRuleSet {
        bandwidth_limits: vec![
            OvnQosBandwidthLimitRule {
                max_kbps: 5000,
                max_burst_kbps: Some(500),
                direction: "egress".into(),
            },
            OvnQosBandwidthLimitRule {
                max_kbps: 8000,
                max_burst_kbps: None,
                direction: "ingress".into(),
            },
        ],
        dscp_marks: vec![OvnQosDscpRule { dscp_mark: 24 }],
        min_bandwidths: vec![],
    };

    // Non-DVR uses cr-lrp-<gw_port_id>
    let spec_central = OvnFipQosSpec {
        fip_id: "fip-1".into(),
        network_id: "ext-net".into(),
        router_id: Some("rtr-1".into()),
        gw_port_id: Some("gw-1".into()),
        floating_ip_address: "203.0.113.20".into(),
        fixed_port_id: Some("vm-port-1".into()),
        is_distributed: false,
        rules: rules.clone(),
    };
    let ops = build_fip_qos_sync_ops(&spec_central, &existing).unwrap();
    assert!(ops.iter().any(|op| op["op"] == "delete" && op["where"] == json!([["_uuid", "==", ["uuid", "q-fip-own"]]])));
    assert!(!ops.iter().any(|op| op["where"] == json!([["_uuid", "==", ["uuid", "q-fip-other"]]])));
    let inserts: Vec<_> = ops.iter().filter(|op| op["op"] == "insert" && op["table"] == "QoS").collect();
    assert_eq!(inserts.len(), 2);
    assert_eq!(inserts[0]["row"]["priority"], OVN_QOS_FIP_RULE_PRIORITY);
    assert_eq!(
        inserts[0]["row"]["match"],
        "inport == \"gw-1\" && ip4.src == 203.0.113.20 && is_chassis_resident(\"cr-lrp-gw-1\")"
    );
    assert_eq!(inserts[0]["row"]["action"], json!(["map", [["dscp", 24]]]));
    assert_eq!(
        inserts[1]["row"]["match"],
        "outport == \"gw-1\" && ip4.dst == 203.0.113.20 && is_chassis_resident(\"cr-lrp-gw-1\")"
    );
    assert_eq!(inserts[1]["row"]["action"], json!(["map", []]));

    // DVR uses fixed_port_id as resident port
    let spec_dvr = OvnFipQosSpec {
        is_distributed: true,
        ..spec_central.clone()
    };
    let dvr_ops = build_fip_qos_sync_ops(&spec_dvr, &[]).unwrap();
    let dvr_egress = dvr_ops.iter().find(|op| op["op"] == "insert" && op["row"]["direction"] == "from-lport").unwrap();
    assert_eq!(
        dvr_egress["row"]["match"],
        "inport == \"gw-1\" && ip4.src == 203.0.113.20 && is_chassis_resident(\"vm-port-1\")"
    );

    // Clear-only (empty rules or missing router_id/gw_port_id) deletes old row without inserting
    let clear_ops = build_fip_qos_sync_ops(
        &OvnFipQosSpec {
            rules: OvnQosRuleSet::default(),
            ..spec_central.clone()
        },
        &existing,
    )
    .unwrap();
    assert_eq!(clear_ops.len(), 2);
    assert_eq!(clear_ops[1]["op"], "delete");

    let no_router_ops = build_fip_qos_sync_ops(
        &OvnFipQosSpec {
            router_id: None,
            ..spec_central.clone()
        },
        &existing,
    )
    .unwrap();
    assert_eq!(no_router_ops.len(), 2);

    // Empty identifiers produce no ops
    assert!(
        build_fip_qos_sync_ops(
            &OvnFipQosSpec {
                fip_id: " ".into(),
                ..spec_central.clone()
            },
            &existing,
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        build_fip_qos_sync_ops(
            &OvnFipQosSpec {
                network_id: "".into(),
                ..spec_central.clone()
            },
            &existing,
        )
        .unwrap()
        .is_empty()
    );

    // Invalid direction fails loudly
    assert!(
        build_fip_qos_sync_ops(
            &OvnFipQosSpec {
                rules: OvnQosRuleSet {
                    bandwidth_limits: vec![OvnQosBandwidthLimitRule {
                        max_kbps: 100,
                        max_burst_kbps: None,
                        direction: "diagonal".into(),
                    }],
                    ..Default::default()
                },
                ..spec_central
            },
            &[],
        )
        .is_err()
    );
}

#[test]
fn router_gw_qos_sync_ops_handles_upsert_clear_and_validation() {
    let existing = vec![
        json!({
            "_uuid": ["uuid", "q-rtr-own"],
            "external_ids": ["map", [["neutron:router_id", "rtr-1"]]]
        }),
        json!({
            "_uuid": ["uuid", "q-rtr-other"],
            "external_ids": ["map", [["neutron:router_id", "rtr-other"]]]
        }),
    ];
    let spec = OvnRouterGwQosSpec {
        router_id: "rtr-1".into(),
        gw_port_id: Some("gw-port-1".into()),
        gw_network_id: Some("ext-net".into()),
        rules: OvnQosRuleSet {
            bandwidth_limits: vec![
                OvnQosBandwidthLimitRule {
                    max_kbps: 10000,
                    max_burst_kbps: Some(1000),
                    direction: "egress".into(),
                },
                OvnQosBandwidthLimitRule {
                    max_kbps: 20000,
                    max_burst_kbps: None,
                    direction: "ingress".into(),
                },
            ],
            dscp_marks: vec![OvnQosDscpRule { dscp_mark: 46 }],
            min_bandwidths: vec![],
        },
    };
    let ops = build_router_gw_qos_sync_ops(&spec, &existing).unwrap();
    assert!(ops.iter().any(|op| op["op"] == "delete" && op["where"] == json!([["_uuid", "==", ["uuid", "q-rtr-own"]]])));
    assert!(!ops.iter().any(|op| op["where"] == json!([["_uuid", "==", ["uuid", "q-rtr-other"]]])));
    let inserts: Vec<_> = ops.iter().filter(|op| op["op"] == "insert" && op["table"] == "QoS").collect();
    assert_eq!(inserts.len(), 2);
    assert_eq!(inserts[0]["row"]["priority"], OVN_QOS_DEFAULT_RULE_PRIORITY);
    assert_eq!(inserts[0]["row"]["match"], "inport == \"gw-port-1\"");
    assert_eq!(inserts[0]["row"]["action"], json!(["map", [["dscp", 46]]]));
    assert_eq!(ovsdb_map_get(&inserts[0]["row"]["external_ids"], "neutron:router_id"), Some("rtr-1"));
    assert_eq!(inserts[1]["row"]["match"], "outport == \"gw-port-1\"");
    assert_eq!(inserts[1]["row"]["action"], json!(["map", []]));

    // Clear when gw_port_id missing or rules empty
    let clear_ops = build_router_gw_qos_sync_ops(
        &OvnRouterGwQosSpec {
            gw_port_id: None,
            ..spec.clone()
        },
        &existing,
    )
    .unwrap();
    assert_eq!(clear_ops.len(), 2);
    assert_eq!(clear_ops[1]["op"], "delete");

    // Empty when gw_network_id missing or router_id blank
    assert!(
        build_router_gw_qos_sync_ops(
            &OvnRouterGwQosSpec {
                gw_network_id: None,
                ..spec.clone()
            },
            &existing,
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        build_router_gw_qos_sync_ops(
            &OvnRouterGwQosSpec {
                router_id: " ".into(),
                ..spec.clone()
            },
            &existing,
        )
        .unwrap()
        .is_empty()
    );

    // Invalid direction rejected
    assert!(
        build_router_gw_qos_sync_ops(
            &OvnRouterGwQosSpec {
                rules: OvnQosRuleSet {
                    min_bandwidths: vec![OvnQosMinBandwidthRule {
                        min_kbps: 100,
                        direction: "invalid".into(),
                    }],
                    ..Default::default()
                },
                ..spec
            },
            &[],
        )
        .is_err()
    );
}
