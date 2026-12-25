use neutron_policy::{PolicyContext, PolicyEnforcer, PolicyTarget};

#[test]
fn enforces_admin_member_and_reader_rbac_rules() {
    let enforcer = PolicyEnforcer::default();

    let admin = PolicyContext {
        user_id: "u-admin".into(),
        project_id: Some("p-admin".into()),
        roles: vec!["admin".into()],
        ..Default::default()
    };
    let member = PolicyContext {
        user_id: "u-mem".into(),
        project_id: Some("p-1".into()),
        roles: vec!["member".into()],
        ..Default::default()
    };
    let reader = PolicyContext {
        user_id: "u-read".into(),
        project_id: Some("p-1".into()),
        roles: vec!["reader".into()],
        ..Default::default()
    };

    assert!(enforcer.enforce("delete_agent", &admin, &PolicyTarget::default()).is_ok());
    assert!(enforcer.enforce("delete_agent", &member, &PolicyTarget::default()).is_err());
    assert!(enforcer.enforce("create_network", &member, &PolicyTarget::default().with("project_id", "p-1")).is_ok());
    assert!(enforcer.enforce("create_network", &member, &PolicyTarget::default().with("project_id", "p-2")).is_err());
    assert!(enforcer.enforce("create_network", &reader, &PolicyTarget::default().with("project_id", "p-1")).is_err());
    assert!(enforcer.enforce("get_network", &reader, &PolicyTarget::default().with("project_id", "p-1")).is_ok());
}

#[test]
fn enforces_owner_mismatch_and_service_role_bypass() {
    let enforcer = PolicyEnforcer::default();

    let service = PolicyContext {
        user_id: "u-nova".into(),
        project_id: Some("p-service".into()),
        roles: vec!["service".into()],
        ..Default::default()
    };
    let member = PolicyContext {
        user_id: "u-mem".into(),
        project_id: Some("p-1".into()),
        roles: vec!["member".into()],
        ..Default::default()
    };
    let reader = PolicyContext {
        user_id: "u-read".into(),
        project_id: Some("p-1".into()),
        roles: vec!["reader".into()],
        ..Default::default()
    };

    // Service role can perform admin-only and cross-project operations
    assert!(enforcer.enforce("update_port:binding:host_id", &service, &PolicyTarget::default()).is_ok());
    assert!(enforcer.enforce("delete_agent", &service, &PolicyTarget::default()).is_ok());
    assert!(
        enforcer
            .enforce("delete_network", &service, &PolicyTarget::default().with("project_id", "p-other"))
            .is_ok()
    );

    // Member & reader cannot act on another project's resources
    assert!(
        enforcer
            .enforce("update_subnet", &member, &PolicyTarget::default().with("project_id", "p-2"))
            .is_err()
    );
    assert!(
        enforcer
            .enforce("delete_vpnservice", &member, &PolicyTarget::default().with("project_id", "p-2"))
            .is_err()
    );
    assert!(
        enforcer
            .enforce("get_router", &reader, &PolicyTarget::default().with("project_id", "p-2"))
            .is_err()
    );

    // Admin-only default security group rule mutations denied for member
    assert!(
        enforcer
            .enforce("create_default_security_group_rule", &member, &PolicyTarget::default())
            .is_err()
    );
    assert!(
        enforcer
            .enforce("delete_default_security_group_rule", &member, &PolicyTarget::default())
            .is_err()
    );
}

#[test]
fn rejects_unprivileged_context_for_reader_and_member_helpers() {
    let enforcer = PolicyEnforcer::default();
    let none = PolicyContext {
        user_id: "u-none".into(),
        project_id: Some("p-1".into()),
        roles: vec!["guest".into()],
        ..Default::default()
    };
    let manager = PolicyContext {
        user_id: "u-mgr".into(),
        project_id: Some("p-1".into()),
        roles: vec!["MANAGER".into()],
        ..Default::default()
    };
    let reader = PolicyContext {
        user_id: "u-read".into(),
        project_id: Some("p-1".into()),
        roles: vec!["reader".into()],
        ..Default::default()
    };

    assert!(!none.is_admin());
    assert!(!none.is_service());
    assert!(!none.is_member());
    assert!(!none.is_reader());
    assert!(
        enforcer
            .enforce("get_network", &none, &PolicyTarget::default().with("project_id", "p-1"))
            .is_err()
    );

    assert!(manager.is_member());
    assert!(manager.is_reader());
    assert!(!reader.is_member());
    assert!(reader.is_reader());
}
