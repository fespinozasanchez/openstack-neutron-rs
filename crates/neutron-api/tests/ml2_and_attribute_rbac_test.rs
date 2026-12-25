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
