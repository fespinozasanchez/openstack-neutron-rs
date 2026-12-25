use neutron_policy::{PolicyContext, PolicyEnforcer, PolicyError, PolicyTarget};

#[test]
fn parses_policy_yaml_and_evaluates_oslo_expressions() {
    let yaml = r#"
# Custom Neutron policy overrides
"custom_allow_all": ""
"custom_deny_all": "!"
"create_network:provider:network_type": 'role:net_admin or role:member'
"custom_combo": "(role:reader and project_id:%(project_id)s) or role:auditor"
"custom_not_guest": "not role:guest"
"alias_target": "rule:custom_allow_all"
"#;
    let enforcer = PolicyEnforcer::from_yaml_str(yaml).unwrap();

    let member = PolicyContext {
        user_id: "u1".into(),
        project_id: Some("p1".into()),
        roles: vec!["member".into()],
        ..Default::default()
    };
    let reader = PolicyContext {
        user_id: "u2".into(),
        project_id: Some("p1".into()),
        roles: vec!["reader".into()],
        ..Default::default()
    };
    let admin = PolicyContext {
        user_id: "u-admin".into(),
        project_id: Some("p-admin".into()),
        roles: vec!["admin".into()],
        ..Default::default()
    };

    assert!(enforcer.enforce("custom_allow_all", &reader, &PolicyTarget::default()).is_ok());
    assert!(enforcer.enforce("alias_target", &reader, &PolicyTarget::default()).is_ok());
    assert!(enforcer.enforce("custom_deny_all", &admin, &PolicyTarget::default()).is_err());
    assert!(
        enforcer
            .enforce("create_network:provider:network_type", &member, &PolicyTarget::default())
            .is_ok()
    );
    assert!(
        enforcer
            .enforce("create_network:provider:network_type", &reader, &PolicyTarget::default())
            .is_err()
    );
    assert!(
        enforcer
            .enforce("custom_combo", &reader, &PolicyTarget::default().with("project_id", "p1"))
            .is_ok()
    );
    assert!(
        enforcer
            .enforce("custom_combo", &reader, &PolicyTarget::default().with("project_id", "p2"))
            .is_err()
    );
    assert!(enforcer.enforce("custom_not_guest", &reader, &PolicyTarget::default()).is_ok());
}

#[test]
fn rejects_invalid_policy_yaml_and_protects_attribute_rules_by_default() {
    let err = PolicyEnforcer::from_yaml_str("not_a_valid_mapping").unwrap_err();
    assert!(matches!(err, PolicyError::Parse { line: 1, .. }));

    let defaults = PolicyEnforcer::default();
    let member = PolicyContext {
        user_id: "u1".into(),
        project_id: Some("p1".into()),
        roles: vec!["member".into()],
        ..Default::default()
    };
    for rule in [
        "create_network:provider:network_type",
        "create_network:router:external",
        "update_network:router:external",
        "create_port:binding:host_id",
        "update_port:binding:host_id",
    ] {
        assert!(
            defaults.enforce(rule, &member, &PolicyTarget::default()).is_err(),
            "member must be denied for {rule}"
        );
    }
}
