use neutron_api::handlers::qos_trunk::qos_rules_from_policy_json;
use neutron_api::handlers::routers::parse_port_range;
use serde_json::json;

#[test]
fn parse_port_range_handles_single_range_whitespace_and_invalid() {
    assert_eq!(parse_port_range(None, None, "ext").unwrap(), None);
    assert_eq!(parse_port_range(Some(8080), None, "ext").unwrap(), Some((8080, 8080)));
    assert_eq!(parse_port_range(None, Some("8080:8090"), "ext").unwrap(), Some((8080, 8090)));
    assert_eq!(parse_port_range(None, Some(" 443 "), "ext").unwrap(), Some((443, 443)));
    assert_eq!(parse_port_range(Some(1), None, "ext").unwrap(), Some((1, 1)));
    assert_eq!(parse_port_range(Some(65535), None, "ext").unwrap(), Some((65535, 65535)));
    assert_eq!(parse_port_range(None, Some(""), "ext").unwrap(), None);

    assert!(parse_port_range(Some(0), None, "ext").is_err());
    assert!(parse_port_range(Some(65536), None, "ext").is_err());
    assert!(parse_port_range(None, Some("9000:8000"), "ext").is_err());
    assert!(parse_port_range(None, Some("0:10"), "ext").is_err());
    assert!(parse_port_range(None, Some("abc:def"), "ext").is_err());
    assert!(parse_port_range(None, Some("80:abc"), "ext").is_err());
}

#[test]
fn qos_rules_from_policy_json_maps_supported_rules() {
    let rules = vec![
        json!({ "type": "bandwidth_limit", "max_kbps": 10000, "max_burst_kbps": 1000, "direction": "egress" }),
        json!({ "type": "bandwidth_limit", "max_kbps": 5000 }),
        json!({ "type": "dscp_marking", "dscp_mark": 46 }),
        json!({ "type": "minimum_bandwidth", "min_kbps": 2000, "direction": "egress" }),
        json!({ "type": "packet_rate_limit", "max_kpps": 100 }),
        json!({ "type": "bandwidth_limit" }),
    ];
    let set = qos_rules_from_policy_json(&rules);
    assert_eq!(set.bandwidth_limits.len(), 2);
    assert_eq!(set.bandwidth_limits[0].max_kbps, 10000);
    assert_eq!(set.bandwidth_limits[0].max_burst_kbps, Some(1000));
    assert_eq!(set.bandwidth_limits[1].direction, "egress");
    assert_eq!(set.bandwidth_limits[1].max_burst_kbps, None);
    assert_eq!(set.dscp_marks.len(), 1);
    assert_eq!(set.dscp_marks[0].dscp_mark, 46);
    assert_eq!(set.min_bandwidths.len(), 1);
    assert_eq!(set.min_bandwidths[0].min_kbps, 2000);
}
