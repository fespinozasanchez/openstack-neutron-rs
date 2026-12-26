use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use neutron_api::handlers::qos_trunk::qos_rules_from_policy_json;
use neutron_api::handlers::routers::{parse_port_range, replace_port_forwarding_ovn};
use neutron_ovn::ovsdb::OvnError;
use neutron_ovn::{
    OvnAgentInfo, OvnBackend, OvnFipQosSpec, OvnFloatingIpSpec, OvnPortForwardingSpec,
    OvnPortQosSpec, OvnPortSpec, OvnRouterGatewaySpec, OvnRouterGwQosSpec, OvnRouterInterfaceSpec,
    OvnSgRuleSpec, OvnStaticRouteSpec, OvnSubPortSpec, OvnSubnetDhcpSpec,
};
use serde_json::json;

struct RecordingOvn {
    fail_delete: bool,
    fail_upsert_pf_id: Option<String>,
    calls: Mutex<Vec<String>>,
}

#[async_trait]
impl OvnBackend for RecordingOvn {
    async fn health_check(&self) -> Result<(), OvnError> { Ok(()) }
    async fn sync_network_create(&self, _: &str, _: &str, _: Option<&str>, _: Option<&str>, _: Option<i32>) -> Result<(), OvnError> { Ok(()) }
    async fn sync_network_update(&self, _: &str, _: &str, _: i64) -> Result<(), OvnError> { Ok(()) }
    async fn sync_network_delete(&self, _: &str) -> Result<(), OvnError> { Ok(()) }
    async fn sync_port_create(&self, _: &OvnPortSpec) -> Result<(), OvnError> { Ok(()) }
    async fn sync_port_update(&self, _: &OvnPortSpec) -> Result<(), OvnError> { Ok(()) }
    async fn sync_port_delete(&self, _: &str, _: &str) -> Result<(), OvnError> { Ok(()) }
    async fn sync_sg_create(&self, _: &str, _: &str) -> Result<(), OvnError> { Ok(()) }
    async fn sync_sg_delete(&self, _: &str) -> Result<(), OvnError> { Ok(()) }
    async fn sync_sg_rule_create(&self, _: &OvnSgRuleSpec) -> Result<(), OvnError> { Ok(()) }
    async fn sync_sg_rule_delete(&self, _: &str, _: &str) -> Result<(), OvnError> { Ok(()) }
    async fn sync_router_create(&self, _: &str, _: &str) -> Result<(), OvnError> { Ok(()) }
    async fn sync_router_delete(&self, _: &str) -> Result<(), OvnError> { Ok(()) }
    async fn sync_router_interface_add(&self, _: &OvnRouterInterfaceSpec) -> Result<(), OvnError> { Ok(()) }
    async fn sync_router_interface_remove(&self, _: &str, _: &str, _: &str) -> Result<(), OvnError> { Ok(()) }
    async fn sync_router_gateway_set(&self, _: &OvnRouterGatewaySpec) -> Result<(), OvnError> { Ok(()) }
    async fn sync_router_gateway_clear(&self, _: &str, _: Option<&str>, _: Option<&str>) -> Result<(), OvnError> { Ok(()) }
    async fn sync_router_static_routes(&self, _: &str, _: &[OvnStaticRouteSpec]) -> Result<(), OvnError> { Ok(()) }
    async fn sync_router_snat_add(&self, _: &str, _: &str, _: &str) -> Result<(), OvnError> { Ok(()) }
    async fn sync_router_snat_remove(&self, _: &str, _: &str) -> Result<(), OvnError> { Ok(()) }
    async fn sync_router_gateway_options(&self, _: &str, _: Option<i32>, _: bool) -> Result<(), OvnError> { Ok(()) }
    async fn sync_floatingip_associate(&self, _: &OvnFloatingIpSpec) -> Result<(), OvnError> { Ok(()) }
    async fn sync_floatingip_disassociate(&self, _: &str, _: &str) -> Result<(), OvnError> { Ok(()) }
    async fn sync_address_group_upsert(&self, _: &str, _: &[String]) -> Result<(), OvnError> { Ok(()) }
    async fn sync_address_group_delete(&self, _: &str) -> Result<(), OvnError> { Ok(()) }
    async fn sync_subnet_dhcp(&self, _: &OvnSubnetDhcpSpec) -> Result<(), OvnError> { Ok(()) }
    async fn sync_subnet_dhcp_delete(&self, _: &str) -> Result<(), OvnError> { Ok(()) }
    async fn sync_port_qos(&self, _: &OvnPortQosSpec) -> Result<(), OvnError> { Ok(()) }
    async fn sync_fip_qos(&self, _: &OvnFipQosSpec) -> Result<(), OvnError> { Ok(()) }
    async fn sync_router_gw_qos(&self, _: &OvnRouterGwQosSpec) -> Result<(), OvnError> { Ok(()) }
    async fn sync_port_forwarding_upsert(&self, spec: &OvnPortForwardingSpec) -> Result<(), OvnError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("upsert:{}:{}", spec.pf_id, spec.external_port_start));
        if self.fail_upsert_pf_id.as_deref() == Some(spec.pf_id.as_str()) {
            return Err(OvnError::Protocol("simulated upsert failure".into()));
        }
        Ok(())
    }
    async fn sync_port_forwarding_delete(&self, spec: &OvnPortForwardingSpec) -> Result<(), OvnError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("delete:{}:{}", spec.pf_id, spec.external_port_start));
        if self.fail_delete {
            return Err(OvnError::Protocol("simulated delete failure".into()));
        }
        Ok(())
    }
    async fn sync_trunk_subports_attach(&self, _: &str, _: &[OvnSubPortSpec]) -> Result<(), OvnError> { Ok(()) }
    async fn sync_trunk_subports_detach(&self, _: &[OvnSubPortSpec]) -> Result<(), OvnError> { Ok(()) }
    async fn list_sb_agents(&self) -> Result<Vec<OvnAgentInfo>, OvnError> { Ok(Vec::new()) }
    async fn list_sb_port_up_map(&self) -> Result<HashMap<String, bool>, OvnError> { Ok(HashMap::new()) }
}

fn sample_pf(pf_id: &str, ext_port: i32) -> OvnPortForwardingSpec {
    OvnPortForwardingSpec {
        pf_id: pf_id.into(),
        floatingip_id: "fip-1".into(),
        floating_ip_address: "203.0.113.10".into(),
        router_id: "rtr-1".into(),
        internal_port_id: "p-1".into(),
        internal_ip_address: "10.0.0.5".into(),
        internal_port_start: 80,
        internal_port_end: 80,
        external_port_start: ext_port,
        external_port_end: ext_port,
        protocol: "tcp".into(),
    }
}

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

#[tokio::test]
async fn replace_port_forwarding_ovn_rolls_back_on_upsert_failure() {
    let old_spec = sample_pf("pf-old", 8080);
    let new_spec = sample_pf("pf-new", 9090);

    // Happy path
    let ok_ovn = RecordingOvn {
        fail_delete: false,
        fail_upsert_pf_id: None,
        calls: Mutex::new(Vec::new()),
    };
    replace_port_forwarding_ovn(&ok_ovn, &old_spec, &new_spec)
        .await
        .unwrap();
    assert_eq!(
        *ok_ovn.calls.lock().unwrap(),
        vec!["delete:pf-old:8080", "upsert:pf-new:9090"]
    );

    // Delete failure aborts before upsert
    let del_fail = RecordingOvn {
        fail_delete: true,
        fail_upsert_pf_id: None,
        calls: Mutex::new(Vec::new()),
    };
    assert!(
        replace_port_forwarding_ovn(&del_fail, &old_spec, &new_spec)
            .await
            .is_err()
    );
    assert_eq!(*del_fail.calls.lock().unwrap(), vec!["delete:pf-old:8080"]);

    // Upsert failure restores old VIPs and returns error
    let upsert_fail = RecordingOvn {
        fail_delete: false,
        fail_upsert_pf_id: Some("pf-new".into()),
        calls: Mutex::new(Vec::new()),
    };
    assert!(
        replace_port_forwarding_ovn(&upsert_fail, &old_spec, &new_spec)
            .await
            .is_err()
    );
    assert_eq!(
        *upsert_fail.calls.lock().unwrap(),
        vec!["delete:pf-old:8080", "upsert:pf-new:9090", "upsert:pf-old:8080"]
    );
}
