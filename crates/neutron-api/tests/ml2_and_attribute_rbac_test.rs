use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use neutron_api::{
    AppState, build_router,
    ml2::{MechanismDriverRegistry, PortBindingContext},
};
use neutron_auth::{AuthError, AuthenticatedIdentity, TokenValidator};
use neutron_config::NeutronConfig;
use neutron_ovn::NoopOvnBackend;
use neutron_policy::PolicyEnforcer;
use std::{collections::HashMap, sync::Arc};
use tower::ServiceExt;

struct MockValidator;

#[async_trait::async_trait]
impl TokenValidator for MockValidator {
    async fn validate(&self, token: &str) -> Result<AuthenticatedIdentity, AuthError> {
        match token {
            "member-token" => Ok(AuthenticatedIdentity {
                user_id: "u-member".into(),
                user_name: "alice".into(),
                project_id: Some("p-tenant".into()),
                project_name: Some("demo".into()),
                domain_id: Some("default".into()),
                roles: vec!["member".into()],
                system_scope: None,
                service_endpoints: HashMap::new(),
            }),
            _ => Err(AuthError::Unauthorized("invalid token".into())),
        }
    }
}

#[test]
fn mechanism_driver_registry_binds_supported_vnic_and_network_types() {
    let reg = MechanismDriverRegistry::from_names(&[
        "ovn".into(),
        "openvswitch".into(),
        "sriovnicswitch".into(),
        "macvtap".into(),
        "unknown-driver".into(),
    ]);
    assert!(reg.is_ovn_enabled());
    assert_eq!(
        reg.driver_names(),
        vec!["ovn", "openvswitch", "sriovnicswitch", "macvtap"]
    );

    let ovn_bind = reg
        .bind_port(&PortBindingContext {
            port_id: "p1".into(),
            network_id: "n1".into(),
            network_type: Some("geneve".into()),
            segmentation_id: Some(100),
            physical_network: None,
            vnic_type: "normal".into(),
            host_id: Some("hv1".into()),
        })
        .unwrap();
    assert_eq!(ovn_bind.driver_name, "ovn");
    assert_eq!(ovn_bind.vif_type, "ovs");
    assert_eq!(ovn_bind.vif_details["ovs_hybrid_plug"], false);

    // vxlan falls through OVN to openvswitch
    let ovs_bind = reg
        .bind_port(&PortBindingContext {
            port_id: "p2".into(),
            network_id: "n2".into(),
            network_type: Some("vxlan".into()),
            segmentation_id: Some(200),
            physical_network: None,
            vnic_type: "normal".into(),
            host_id: Some("hv1".into()),
        })
        .unwrap();
    assert_eq!(ovs_bind.driver_name, "openvswitch");
    assert_eq!(ovs_bind.vif_details["ovs_hybrid_plug"], true);

    // SR-IOV direct without OVN
    let sriov_only = MechanismDriverRegistry::from_names(&["sriovnicswitch".into()]);
    assert!(!sriov_only.is_ovn_enabled());
    let sriov_bind = sriov_only
        .bind_port(&PortBindingContext {
            port_id: "p3".into(),
            network_id: "n3".into(),
            network_type: Some("vlan".into()),
            segmentation_id: Some(42),
            physical_network: Some("physnet1".into()),
            vnic_type: "direct".into(),
            host_id: Some("hv1".into()),
        })
        .unwrap();
    assert_eq!(sriov_bind.vif_type, "hw_veb");
    assert_eq!(sriov_bind.vif_details["vlan"], 42);

    // Macvtap
    let macvtap_only = MechanismDriverRegistry::from_names(&["macvtap".into()]);
    let mt_bind = macvtap_only
        .bind_port(&PortBindingContext {
            port_id: "p4".into(),
            network_id: "n4".into(),
            network_type: Some("flat".into()),
            segmentation_id: None,
            physical_network: Some("physnet1".into()),
            vnic_type: "macvtap".into(),
            host_id: Some("hv1".into()),
        })
        .unwrap();
    assert_eq!(mt_bind.vif_type, "macvtap");
    assert_eq!(
        mt_bind.vif_details,
        serde_json::json!({
            "port_filter": false,
            "connectivity": "l2"
        })
    );
}

#[test]
fn mechanism_driver_registry_handles_empty_duplicates_case_and_priority() {
    // Default registry enables only OVN
    let default_reg = MechanismDriverRegistry::default();
    assert!(default_reg.is_ovn_enabled());
    assert_eq!(default_reg.driver_names(), vec!["ovn"]);

    // Empty / whitespace / unknown-only config
    let empty_reg = MechanismDriverRegistry::from_names(&[]);
    assert!(!empty_reg.is_ovn_enabled());
    assert!(empty_reg.driver_names().is_empty());
    assert!(!empty_reg.has_driver("ovn"));
    assert!(
        empty_reg
            .bind_port(&PortBindingContext {
                port_id: "p".into(),
                network_id: "n".into(),
                network_type: Some("geneve".into()),
                segmentation_id: Some(1),
                physical_network: None,
                vnic_type: "normal".into(),
                host_id: None,
            })
            .is_none()
    );

    let unknown_only = MechanismDriverRegistry::from_names(&[
        "".into(),
        "   ".into(),
        "linuxbridge".into(),
        "bogus".into(),
    ]);
    assert!(!unknown_only.is_ovn_enabled());
    assert!(unknown_only.driver_names().is_empty());

    // Deduplication, trimming, and case normalization preserve first-seen order
    let dedup = MechanismDriverRegistry::from_names(&[
        "  OpenVSwitch ".into(),
        "".into(),
        "openvswitch".into(),
        "   ".into(),
        "OVN".into(),
        "ovn".into(),
        "SRIOVNICSWITCH".into(),
        "sriovnicswitch".into(),
        "Macvtap".into(),
        "macvtap".into(),
    ]);
    assert_eq!(
        dedup.driver_names(),
        vec!["openvswitch", "ovn", "sriovnicswitch", "macvtap"]
    );
    assert!(dedup.has_driver("  OVN "));
    assert!(dedup.has_driver("openvswitch"));
    assert!(!dedup.has_driver("linuxbridge"));
    assert!(dedup.is_ovn_enabled());

    // Priority order: openvswitch listed before ovn wins for vlan/normal, ovn handles geneve/normal
    let vlan_res = dedup
        .bind_port(&PortBindingContext {
            port_id: "p-vlan".into(),
            network_id: "n-vlan".into(),
            network_type: Some("VLAN".into()),
            segmentation_id: Some(50),
            physical_network: Some("physnet1".into()),
            vnic_type: "NORMAL".into(),
            host_id: Some("hv1".into()),
        })
        .unwrap();
    assert_eq!(vlan_res.driver_name, "openvswitch");
    assert_eq!(vlan_res.vif_type, "ovs");
    assert_eq!(
        vlan_res.vif_details,
        serde_json::json!({
            "port_filter": true,
            "ovs_hybrid_plug": true,
            "connectivity": "l2"
        })
    );

    let geneve_res = dedup
        .bind_port(&PortBindingContext {
            port_id: "p-gen".into(),
            network_id: "n-gen".into(),
            network_type: Some("geneve".into()),
            segmentation_id: Some(10),
            physical_network: None,
            vnic_type: "normal".into(),
            host_id: Some("hv1".into()),
        })
        .unwrap();
    assert_eq!(geneve_res.driver_name, "ovn");
    assert_eq!(geneve_res.vif_type, "ovs");
    assert_eq!(
        geneve_res.vif_details,
        serde_json::json!({
            "port_filter": true,
            "ovs_hybrid_plug": false,
            "connectivity": "l2"
        })
    );
}

#[test]
fn mechanism_drivers_enforce_exact_supported_vnic_and_network_matrices() {
    let make_ctx = |nt: Option<&str>, vnic: &str, seg: Option<i32>| PortBindingContext {
        port_id: "p".into(),
        network_id: "n".into(),
        network_type: nt.map(str::to_string),
        segmentation_id: seg,
        physical_network: Some("physnet1".into()),
        vnic_type: vnic.into(),
        host_id: Some("hv1".into()),
    };

    // OVN matrix
    let ovn = MechanismDriverRegistry::from_names(&["ovn".into()]);
    for vnic in ["normal", "baremetal", "direct", "virtio-forwarder"] {
        for nt in [None, Some("local"), Some("flat"), Some("vlan"), Some("geneve")] {
            let res = ovn.bind_port(&make_ctx(nt, vnic, Some(10))).unwrap();
            assert_eq!(res.driver_name, "ovn");
            assert_eq!(res.vif_type, "ovs");
            assert_eq!(res.vif_details["port_filter"], true);
            assert_eq!(res.vif_details["ovs_hybrid_plug"], false);
            assert_eq!(res.vif_details["connectivity"], "l2");
        }
    }
    assert!(ovn.bind_port(&make_ctx(Some("vxlan"), "normal", Some(10))).is_none());
    assert!(ovn.bind_port(&make_ctx(Some("gre"), "normal", Some(10))).is_none());
    assert!(ovn.bind_port(&make_ctx(Some("vlan"), "macvtap", Some(10))).is_none());
    assert!(ovn.bind_port(&make_ctx(Some("vlan"), "direct-physical", Some(10))).is_none());

    // OpenVSwitch matrix
    let ovs = MechanismDriverRegistry::from_names(&["openvswitch".into()]);
    for nt in [None, Some("local"), Some("flat"), Some("vlan"), Some("gre"), Some("vxlan")] {
        let res = ovs.bind_port(&make_ctx(nt, "normal", Some(20))).unwrap();
        assert_eq!(res.driver_name, "openvswitch");
        assert_eq!(res.vif_type, "ovs");
        assert_eq!(res.vif_details["ovs_hybrid_plug"], true);
    }
    assert!(ovs.bind_port(&make_ctx(Some("geneve"), "normal", Some(20))).is_none());
    assert!(ovs.bind_port(&make_ctx(Some("vlan"), "direct", Some(20))).is_none());

    // SR-IOV matrix (macvtap -> vif_type=macvtap, direct/direct-physical -> hw_veb, optional vlan)
    let sriov = MechanismDriverRegistry::from_names(&["sriovnicswitch".into()]);
    let sriov_no_vlan = sriov.bind_port(&make_ctx(Some("flat"), "direct", None)).unwrap();
    assert_eq!(sriov_no_vlan.driver_name, "sriovnicswitch");
    assert_eq!(sriov_no_vlan.vif_type, "hw_veb");
    assert_eq!(
        sriov_no_vlan.vif_details,
        serde_json::json!({ "port_filter": false, "connectivity": "l2" })
    );
    let sriov_dp = sriov
        .bind_port(&make_ctx(Some("vlan"), "direct-physical", Some(77)))
        .unwrap();
    assert_eq!(sriov_dp.vif_type, "hw_veb");
    assert_eq!(sriov_dp.vif_details["vlan"], 77);
    let sriov_mt = sriov
        .bind_port(&make_ctx(Some("vlan"), "MACVTAP", Some(88)))
        .unwrap();
    assert_eq!(sriov_mt.vif_type, "macvtap");
    assert_eq!(sriov_mt.vif_details["vlan"], 88);
    assert!(sriov.bind_port(&make_ctx(Some("vlan"), "normal", Some(10))).is_none());
    assert!(sriov.bind_port(&make_ctx(Some("geneve"), "direct", Some(10))).is_none());
    assert!(sriov.bind_port(&make_ctx(Some("local"), "direct", None)).is_none());

    // Macvtap matrix & priority over SR-IOV
    let mt_first = MechanismDriverRegistry::from_names(&["macvtap".into(), "sriovnicswitch".into()]);
    assert!(!mt_first.is_ovn_enabled());
    let mt = mt_first.bind_port(&make_ctx(Some("vlan"), "macvtap", Some(5))).unwrap();
    assert_eq!(mt.driver_name, "macvtap");
    assert_eq!(mt.vif_type, "macvtap");
    assert!(mt.vif_details.get("vlan").is_none());
    let fallthrough = mt_first.bind_port(&make_ctx(Some("vlan"), "direct", Some(5))).unwrap();
    assert_eq!(fallthrough.driver_name, "sriovnicswitch");
    assert!(mt_first.bind_port(&make_ctx(Some("vxlan"), "macvtap", Some(5))).is_none());
}

#[tokio::test]
async fn null_provider_attribute_does_not_trigger_attribute_forbidden() {
    let app = build_router(AppState::new(
        NeutronConfig::default(),
        None,
        Arc::new(MockValidator),
        PolicyEnforcer::default(),
        Arc::new(NoopOvnBackend),
    ));

    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2.0/networks")
                .header("X-Auth-Token", "member-token")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"network":{"name":"ok","provider:network_type":null,"router:external":false}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn non_admin_cannot_spoof_provider_external_or_binding_host_attributes() {
    let app = build_router(AppState::new(
        NeutronConfig::default(),
        None,
        Arc::new(MockValidator),
        PolicyEnforcer::default(),
        Arc::new(NoopOvnBackend),
    ));

    let cases = [
        (
            Method::POST,
            "/v2.0/networks",
            r#"{"network":{"name":"spoof","provider:network_type":"vlan"}}"#,
        ),
        (
            Method::POST,
            "/v2.0/networks",
            r#"{"network":{"name":"spoof","provider:physical_network":"physnet1"}}"#,
        ),
        (
            Method::POST,
            "/v2.0/networks",
            r#"{"network":{"name":"spoof","provider:segmentation_id":100}}"#,
        ),
        (
            Method::POST,
            "/v2.0/networks",
            r#"{"network":{"name":"spoof","router:external":true}}"#,
        ),
        (
            Method::POST,
            "/v2.0/ports",
            r#"{"port":{"network_id":"n1","binding:host_id":"hv-spoof"}}"#,
        ),
    ];

    for (method, path, body) in cases {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header("X-Auth-Token", "member-token")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "member must receive 403 for {method} {path} body={body}, got {}",
            resp.status()
        );
    }
}

#[tokio::test]
async fn policy_yaml_override_allows_attribute_when_explicitly_granted() {
    let policy =
        PolicyEnforcer::from_yaml_str(r#""create_network:provider:network_type": "role:member""#)
            .unwrap();
    let app = build_router(AppState::new(
        NeutronConfig::default(),
        None,
        Arc::new(MockValidator),
        policy,
        Arc::new(NoopOvnBackend),
    ));

    // With no DB configured, passing RBAC returns 500 (not 403).
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2.0/networks")
                .header("X-Auth-Token", "member-token")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"network":{"name":"ok","provider:network_type":"vlan"}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(resp.status(), StatusCode::FORBIDDEN);
}
