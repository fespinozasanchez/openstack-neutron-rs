use neutron_db::{
    DbError, Ml2AllocationConfig, parse_id_ranges, parse_vlan_ranges, validate_segment_request,
};

#[test]
fn parses_valid_and_rejects_invalid_ml2_ranges() {
    assert_eq!(
        parse_id_ranges(&["100:200".into(), "500:500".into()]).unwrap(),
        vec![(100, 200), (500, 500)]
    );
    assert!(matches!(parse_id_ranges(&["bad".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_id_ranges(&["200:100".into()]), Err(DbError::BadRequest(_))));
    assert!(matches!(parse_id_ranges(&["0:10".into()]), Err(DbError::BadRequest(_))));

    assert_eq!(
        parse_vlan_ranges(&["physnet1".into(), "physnet2:100:200".into()]).unwrap(),
        vec![("physnet1".into(), None), ("physnet2".into(), Some((100, 200)))]
    );
    assert!(matches!(
        parse_vlan_ranges(&["physnet1:0:4094".into()]),
        Err(DbError::BadRequest(_))
    ));
    assert!(matches!(
        parse_vlan_ranges(&["physnet1:1:4095".into()]),
        Err(DbError::BadRequest(_))
    ));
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

    assert!(validate_segment_request("flat", Some("physnet-flat"), None, &cfg).is_ok());
    assert!(validate_segment_request("flat", Some("unknown"), None, &cfg).is_err());
    assert!(validate_segment_request("flat", Some("physnet-flat"), Some(10), &cfg).is_err());

    assert!(validate_segment_request("vlan", Some("physnet-vlan"), Some(150), &cfg).is_ok());
    assert!(validate_segment_request("vlan", Some("unknown"), None, &cfg).is_err());
    assert!(validate_segment_request("vlan", Some("physnet-vlan"), Some(4095), &cfg).is_err());

    assert!(validate_segment_request("vxlan", None, Some(1000), &cfg).is_ok());
    assert!(validate_segment_request("vxlan", Some("p"), None, &cfg).is_err());
    assert!(validate_segment_request("geneve", None, Some(2000), &cfg).is_ok());
    assert!(validate_segment_request("gre", None, Some(50), &cfg).is_ok());
    assert!(validate_segment_request("gre", None, Some(0), &cfg).is_err());
    assert!(validate_segment_request("stt", None, None, &cfg).is_err());
}
