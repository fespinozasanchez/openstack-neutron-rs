use neutron_db::{
    DbError, Ml2AllocationConfig, parse_id_ranges, parse_vlan_ranges, validate_segment_request,
};

#[test]
fn parses_valid_and_rejects_invalid_ml2_ranges() {
    assert_eq!(
        parse_id_ranges(&[
            "".into(),
            "   ".into(),
            " 1 : 1 ".into(),
            "100".into(),
            " 42 ".into(),
            "100:200".into(),
            "500:500".into(),
        ])
        .unwrap(),
        vec![(1, 1), (100, 100), (42, 42), (100, 200), (500, 500)]
    );
    assert!(matches!(parse_id_ranges(&["bad".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_id_ranges(&["0".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_id_ranges(&["-5".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_id_ranges(&["1:2:3".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_id_ranges(&["abc:10".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_id_ranges(&["10:xyz".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_id_ranges(&["200:100".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_id_ranges(&["0:10".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_id_ranges(&["-5:10".into()]), Err(DbError::BadRequest(_))));

    assert_eq!(
        parse_vlan_ranges(&[
            "".into(),
            "physnet1".into(),
            "physnet2:1:4094".into(),
            "physnet3:100:100".into(),
        ])
        .unwrap(),
        vec![
            ("physnet1".into(), None),
            ("physnet2".into(), Some((1, 4094))),
            ("physnet3".into(), Some((100, 100))),
        ]
    );
    assert!(matches!(parse_vlan_ranges(&[":1:10".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_vlan_ranges(&["p:1:2:3".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_vlan_ranges(&["p:a:2".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_vlan_ranges(&["p:1:b".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_vlan_ranges(&["physnet1:200:100".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_vlan_ranges(&["physnet1:0:4094".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_vlan_ranges(&["physnet1:1:4095".into()]), Err(DbError::BadRequest(_))));
}

#[test]
fn validates_all_ml2_network_types() {
    let type_drivers = vec![
        "local".into(),
        "flat".into(),
        "vlan".into(),
        "vxlan".into(),
        "gre".into(),
        "geneve".into(),
    ];
    let flat_networks = vec!["physnet-flat".into()];
    let vlan_ranges = vec!["physnet-vlan:100:200".into()];
    let cfg = Ml2AllocationConfig {
        type_drivers: &type_drivers,
        flat_networks: &flat_networks,
        network_vlan_ranges: &vlan_ranges,
        geneve_vni_ranges: &[],
        vxlan_vni_ranges: &[],
        gre_tunnel_id_ranges: &[],
    };

    assert!(validate_segment_request("local", None, None, &cfg).is_ok());
    assert!(validate_segment_request("local", Some("p"), None, &cfg).is_err());
    assert!(validate_segment_request("local", None, Some(1), &cfg).is_err());

    assert!(validate_segment_request("flat", Some("physnet-flat"), None, &cfg).is_ok());
    assert!(validate_segment_request("flat", None, None, &cfg).is_err());
    assert!(validate_segment_request("flat", Some("  "), None, &cfg).is_err());
    assert!(validate_segment_request("flat", Some("unknown"), None, &cfg).is_err());
    assert!(validate_segment_request("flat", Some("physnet-flat"), Some(10), &cfg).is_err());

    // Wildcard flat network accepts any non-empty physnet
    let wildcard_flat = vec!["*".into()];
    let wildcard_cfg = Ml2AllocationConfig {
        type_drivers: &[],
        flat_networks: &wildcard_flat,
        ..cfg.clone()
    };
    assert!(validate_segment_request("flat", Some("any-physnet"), None, &wildcard_cfg).is_ok());
    assert!(validate_segment_request("flat", Some(""), None, &wildcard_cfg).is_err());
    // Empty type_drivers allows known network types
    assert!(validate_segment_request("vxlan", None, Some(1), &wildcard_cfg).is_ok());

    // Disallowed type driver rejected
    let vlan_only = vec!["VLAN".into()];
    let restricted_cfg = Ml2AllocationConfig {
        type_drivers: &vlan_only,
        ..cfg.clone()
    };
    assert!(validate_segment_request("vlan", Some("physnet-vlan"), Some(100), &restricted_cfg).is_ok());
    assert!(validate_segment_request("geneve", None, Some(10), &restricted_cfg).is_err());

    // VLAN bounds
    assert!(validate_segment_request("vlan", Some("physnet-vlan"), Some(1), &cfg).is_ok());
    assert!(validate_segment_request("vlan", Some("physnet-vlan"), Some(4094), &cfg).is_ok());
    assert!(validate_segment_request("vlan", Some("physnet-vlan"), Some(0), &cfg).is_err());
    assert!(validate_segment_request("vlan", Some("physnet-vlan"), Some(4095), &cfg).is_err());
    assert!(validate_segment_request("vlan", None, Some(10), &cfg).is_err());
    assert!(validate_segment_request("vlan", Some("unknown"), None, &cfg).is_err());

    // VXLAN bounds
    assert!(validate_segment_request("vxlan", None, Some(1), &cfg).is_ok());
    assert!(validate_segment_request("vxlan", None, Some(16_777_215), &cfg).is_ok());
    assert!(validate_segment_request("vxlan", None, Some(0), &cfg).is_err());
    assert!(validate_segment_request("vxlan", None, Some(16_777_216), &cfg).is_err());
    assert!(validate_segment_request("vxlan", Some("p"), None, &cfg).is_err());

    // Geneve bounds
    assert!(validate_segment_request("geneve", None, Some(1), &cfg).is_ok());
    assert!(validate_segment_request("geneve", None, Some(16_777_215), &cfg).is_ok());
    assert!(validate_segment_request("geneve", None, Some(0), &cfg).is_err());
    assert!(validate_segment_request("geneve", None, Some(16_777_216), &cfg).is_err());
    assert!(validate_segment_request("geneve", Some("p"), None, &cfg).is_err());

    // GRE bounds
    assert!(validate_segment_request("gre", None, Some(1), &cfg).is_ok());
    assert!(validate_segment_request("gre", None, Some(i32::MAX), &cfg).is_ok());
    assert!(validate_segment_request("gre", None, Some(0), &cfg).is_err());
    assert!(validate_segment_request("gre", None, Some(-1), &cfg).is_err());
    assert!(validate_segment_request("gre", Some("p"), None, &cfg).is_err());

    assert!(validate_segment_request("stt", None, None, &cfg).is_err());
}
