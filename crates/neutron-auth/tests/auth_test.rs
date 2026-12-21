use neutron_auth::{AuthenticatedIdentity, StaticTokenValidator, TokenValidator};

#[tokio::test]
async fn static_validator_accepts_known_token_and_rejects_unknown() {
    let v = StaticTokenValidator::default().with_token(
        "tok-ok",
        AuthenticatedIdentity {
            user_id: "u1".into(),
            user_name: "admin".into(),
            project_id: Some("p1".into()),
            project_name: Some("admin".into()),
            domain_id: Some("default".into()),
            roles: vec!["admin".into()],
            system_scope: None,
            service_endpoints: Default::default(),
        },
    );
    assert_eq!(v.validate("tok-ok").await.unwrap().user_id, "u1");
    assert!(v.validate("tok-bad").await.is_err());
}
