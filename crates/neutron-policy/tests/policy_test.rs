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
