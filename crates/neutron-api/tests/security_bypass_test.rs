use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use neutron_api::{AppState, build_router};
use neutron_auth::{AuthError, AuthenticatedIdentity, TokenValidator};
use neutron_config::NeutronConfig;
use neutron_ovn::NoopOvnBackend;
use neutron_policy::PolicyEnforcer;
use serde_json::Value;
use std::{collections::HashMap, sync::Arc};
use tower::ServiceExt;

struct MockValidator;

#[async_trait::async_trait]
impl TokenValidator for MockValidator {
    async fn validate(&self, token: &str) -> Result<AuthenticatedIdentity, AuthError> {
        match token {
            "admin-token" => Ok(AuthenticatedIdentity {
                user_id: "u-admin".into(),
                user_name: "admin".into(),
                project_id: Some("p-admin".into()),
                project_name: Some("admin".into()),
                domain_id: Some("default".into()),
                roles: vec!["admin".into(), "member".into()],
                system_scope: None,
                service_endpoints: HashMap::new(),
            }),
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

fn test_app() -> axum::Router {
    let state = AppState::new(
        NeutronConfig::default(),
        None,
        Arc::new(MockValidator),
        PolicyEnforcer::default(),
        Arc::new(NoopOvnBackend),
    );
    build_router(state)
}

#[tokio::test]
async fn public_discovery_and_healthcheck_succeed_without_token() {
    let app = test_app();
    for path in ["/healthcheck", "/", "/v2.0", "/v2.0/"] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path {path} should return 200");
    }
}

#[tokio::test]
async fn all_protected_endpoints_reject_missing_or_invalid_token() {
    let app = test_app();
    let protected = [
        (Method::GET, "/v2.0/extensions"),
        (Method::GET, "/v2.0/networks"),
        (Method::POST, "/v2.0/networks"),
        (Method::GET, "/v2.0/subnets"),
        (Method::GET, "/v2.0/subnetpools"),
        (Method::GET, "/v2.0/address-scopes"),
        (Method::GET, "/v2.0/ports"),
        (Method::GET, "/v2.0/security-groups"),
        (Method::GET, "/v2.0/security-group-rules"),
        (Method::GET, "/v2.0/address-groups"),
        (Method::GET, "/v2.0/routers"),
        (Method::GET, "/v2.0/floatingips"),
        (Method::GET, "/v2.0/qos/policies"),
        (Method::GET, "/v2.0/qos/rule-types"),
        (Method::GET, "/v2.0/trunks"),
        (Method::GET, "/v2.0/policies"),
        (Method::GET, "/v2.0/quotas"),
        (Method::GET, "/v2.0/agents"),
        (Method::GET, "/v2.0/service-providers"),
        (Method::GET, "/v2.0/flavors"),
        (Method::GET, "/v2.0/vpn/vpnservices"),
        (Method::GET, "/v2.0/local_ips"),
        (Method::GET, "/v2.0/ndp_proxies"),
        (Method::GET, "/v2.0/log/logs"),
        (Method::GET, "/v2.0/metering/metering-labels"),
        (Method::GET, "/v2.0/bgp-speakers"),
        (Method::GET, "/v2.0/bgp-peers"),
    ];

    for (method, path) in protected {
        // 1. No token -> 401
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "missing token must fail with 401 on {method} {path}"
        );

        // 2. Spoofed token -> 401
        let resp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header("content-type", "application/json")
                    .header("X-Auth-Token", "forged-token")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp2.status(),
            StatusCode::UNAUTHORIZED,
            "forged token must fail with 401 on {method} {path}"
        );
    }
}

#[tokio::test]
async fn member_cannot_bypass_admin_only_endpoints() {
    let app = test_app();
    let admin_only = [
        (Method::GET, "/v2.0/agents"),
        (Method::GET, "/v2.0/segments"),
        (Method::GET, "/v2.0/network-ip-availabilities"),
        (Method::GET, "/v2.0/network-segment-ranges"),
        (Method::PUT, "/v2.0/quotas/p-tenant"),
        (Method::DELETE, "/v2.0/quotas/p-tenant"),
        (Method::GET, "/v2.0/bgp-speakers"),
        (Method::GET, "/v2.0/bgp-peers"),
    ];

    for (method, path) in admin_only {
        let req = Request::builder()
            .method(method.clone())
            .uri(path)
            .header("X-Auth-Token", "member-token")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "member must be denied with 403 on admin-only {method} {path}"
        );
    }
}

#[tokio::test]
async fn valid_token_can_list_all_extensions_and_qos_rule_types() {
    let app = test_app();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v2.0/extensions")
                .header("X-Auth-Token", "member-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let exts = json["extensions"].as_array().unwrap();
    assert!(exts.len() >= 100, "expected >=100 extensions, got {}", exts.len());

    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v2.0/qos/rule-types")
                .header("X-Auth-Token", "member-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
}
