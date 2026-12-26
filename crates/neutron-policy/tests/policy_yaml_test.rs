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

fn ctx_with(user_id: &str, project_id: Option<&str>, roles: &[&str], scope: Option<&str>) -> PolicyContext {
    PolicyContext {
        user_id: user_id.into(),
        project_id: project_id.map(str::to_string),
        roles: roles.iter().map(|r| r.to_string()).collect(),
        system_scope: scope.map(str::to_string),
        ..Default::default()
    }
}

#[test]
fn load_file_empty_markers_comments_quotes_and_rule_introspection() {
    let defaults = PolicyEnforcer::default();
    let base_count = defaults.rule_count();
    assert!(base_count > 50);
    assert_eq!(defaults.rule("delete_agent"), Some("admin_or_service"));
    assert_eq!(defaults.rule("does_not_exist"), None);

    // Empty / doc markers return unmodified defaults
    for empty in ["", "   \n  ", "{}", "---", "---\n...\n{\n}\n"] {
        let e = PolicyEnforcer::from_yaml_str(empty).unwrap();
        assert_eq!(e.rule_count(), base_count, "input={empty:?}");
    }

    // Comments, quoted keys/values with colons/hashes/escapes, trailing commas
    let yaml = r##"
---
# full line comment
"quoted#key: with colon": "role:auditor" # trailing comment
'single#key: with colon': 'role:viewer',
"escaped_quote_key\"1": "role:eq_role"
"hash_in_double": "role:hash_role" # real comment
"hash_in_double_val": "role:a#b" # after quoted hash
'hash_in_single_val': 'role:c#d' # after single quoted hash
"escaped_quote_in_val": "role:\"quoted\"#still_in_quotes" # trailing
"single_quote_in_double": "role:it's#fine" # trailing
"double_quote_in_single": 'role:say"hi"#fine' # trailing
"unmatched_dquote_in_single": 'role:say"hi#still' # trailing
'unmatched_squote_in_double': "role:it's#still" # trailing
"single_bs_in_single": 'role:a\' # trailing comment
'key"with: colon': "role:k1"
"key'with: colon": "role:k2"
'key\\': "role:k3"
"escaped_bs": "role:bs\\role"
'single_escaped': 'role:it''s'
"mismatched_double": "unclosed'
"mismatched_single": 'unclosed"
"tiny_quote": "
a:b: "role:split_second"
"override_me": "rule:admin_or_owner"
"delete_agent": "role:reader"
...
"##;
    let e = PolicyEnforcer::from_yaml_str(yaml).unwrap();
    // 22 new keys + 1 overridden default key (delete_agent)
    assert_eq!(e.rule_count(), base_count + 22);
    assert_eq!(e.rule("delete_agent"), Some("role:reader"));
    assert_eq!(e.rule("quoted#key: with colon"), Some("role:auditor"));
    assert_eq!(e.rule("single#key: with colon"), Some("role:viewer"));
    assert_eq!(e.rule("escaped_quote_key\"1"), Some("role:eq_role"));
    assert_eq!(e.rule("hash_in_double"), Some("role:hash_role"));
    assert_eq!(e.rule("hash_in_double_val"), Some("role:a#b"));
    assert_eq!(e.rule("hash_in_single_val"), Some("role:c#d"));
    assert_eq!(e.rule("escaped_quote_in_val"), Some("role:\"quoted\"#still_in_quotes"));
    assert_eq!(e.rule("single_quote_in_double"), Some("role:it's#fine"));
    assert_eq!(e.rule("double_quote_in_single"), Some("role:say\"hi\"#fine"));
    assert_eq!(e.rule("unmatched_dquote_in_single"), Some("role:say\"hi#still"));
    assert_eq!(e.rule("unmatched_squote_in_double"), Some("role:it's#still"));
    assert_eq!(e.rule("single_bs_in_single"), Some("role:a\\"));
    assert_eq!(e.rule("key\"with: colon"), Some("role:k1"));
    assert_eq!(e.rule("key'with: colon"), Some("role:k2"));
    assert_eq!(e.rule("key\\\\"), Some("role:k3"));
    assert_eq!(e.rule("escaped_bs"), Some("role:bs\\role"));
    assert_eq!(e.rule("single_escaped"), Some("role:it's"));
    assert_eq!(e.rule("mismatched_double"), Some("\"unclosed'"));
    assert_eq!(e.rule("mismatched_single"), Some("'unclosed\""));
    assert_eq!(e.rule("tiny_quote"), Some("\""));
    assert_eq!(e.rule("a:b"), Some("role:split_second"));

    // load_file roundtrip and missing file Io error
    let path = std::env::temp_dir().join(format!("neutron_policy_test_{}.yaml", std::process::id()));
    std::fs::write(&path, "\"temp_rule\": \"role:temp_ok\"\n").unwrap();
    let loaded = PolicyEnforcer::load_file(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(loaded.rule("temp_rule"), Some("role:temp_ok"));
    assert!(
        loaded
            .enforce("temp_rule", &ctx_with("u1", Some("p1"), &["temp_ok"], None), &PolicyTarget::default())
            .is_ok()
    );
    assert!(matches!(
        PolicyEnforcer::load_file("/nonexistent/path/to/policy.yaml"),
        Err(PolicyError::Io { .. })
    ));

    // Malformed lines: empty key & missing colon
    assert!(matches!(
        PolicyEnforcer::from_yaml_str("\"\": \"role:member\""),
        Err(PolicyError::Parse { line: 1, .. })
    ));
    assert!(matches!(
        PolicyEnforcer::from_yaml_str(": \"role:member\""),
        Err(PolicyError::Parse { line: 1, .. })
    ));
}

#[test]
fn boolean_ast_precedence_parens_word_boundaries_and_cycle_detection() {
    let mut lines = vec![
        r#""prec": "role:a or role:b and role:c""#.to_string(),
        r#""prec_case": "ROLE:A OR (role:b AND NOT role:c)""#.to_string(),
        r#""adj_parens": "(role:a)or(role:b)""#.to_string(),
        r#""adj_and": "(role:a)and(role:b)""#.to_string(),
        r#""nested_parens": "((role:a))""#.to_string(),
        r#""split_parens": "(role:a) and (role:b)""#.to_string(),
        r#""pair_parens": "(role:a)(role:b)""#.to_string(),
        r#""multi_or": "role:z or role:x or role:a""#.to_string(),
        r#""unbalanced_open": "(role:a""#.to_string(),
        r#""unbalanced_close": "role:a)""#.to_string(),
        r#""word_boundary_or": "role:order""#.to_string(),
        r#""word_boundary_and": "role:android""#.to_string(),
        r#""at_allow": "@""#.to_string(),
        r#""cyc_self": "rule:cyc_self""#.to_string(),
        r#""cyc_a": "rule:cyc_b""#.to_string(),
        r#""cyc_b": "rule:cyc_a""#.to_string(),
        r#""cyc_or": "rule:cyc_or or role:never""#.to_string(),
        r#""cyc_and": "role:a and rule:cyc_and""#.to_string(),
        r#""cyc_paren": "(rule:cyc_paren)""#.to_string(),
        r#""cyc_not": "not rule:cyc_not""#.to_string(),
    ];
    // Exact depth boundary: chain_16 has 16 rule hops -> succeeds; chain_17 has 17 hops -> fails closed
    lines.push(r#""chain_0": "@""#.to_string());
    for i in 1..=17 {
        lines.push(format!(r#""chain_{i}": "rule:chain_{}""#, i - 1));
    }
    let e = PolicyEnforcer::from_yaml_str(&lines.join("\n")).unwrap();
    let t = PolicyTarget::default();

    let a = ctx_with("u1", Some("p1"), &["a"], None);
    let b = ctx_with("u1", Some("p1"), &["b"], None);
    let bc = ctx_with("u1", Some("p1"), &["b", "c"], None);
    let ab = ctx_with("u1", Some("p1"), &["a", "b"], None);

    assert!(e.enforce("prec", &a, &t).is_ok());
    assert!(e.enforce("prec", &b, &t).is_err());
    assert!(e.enforce("prec", &bc, &t).is_ok());
    assert!(e.enforce("prec_case", &b, &t).is_ok());
    assert!(e.enforce("prec_case", &bc, &t).is_err());
    assert!(e.enforce("adj_parens", &a, &t).is_ok());
    assert!(e.enforce("adj_parens", &b, &t).is_ok());
    assert!(e.enforce("adj_parens", &ctx_with("u", None, &["c"], None), &t).is_err());
    assert!(e.enforce("adj_and", &a, &t).is_err());
    assert!(e.enforce("adj_and", &ab, &t).is_ok());
    assert!(e.enforce("nested_parens", &a, &t).is_ok());
    assert!(e.enforce("split_parens", &a, &t).is_err());
    assert!(e.enforce("split_parens", &ab, &t).is_ok());
    assert!(e.enforce("pair_parens", &a, &t).is_err());
    assert!(e.enforce("multi_or", &a, &t).is_ok());
    assert!(e.enforce("unbalanced_open", &a, &t).is_err());
    assert!(e.enforce("unbalanced_close", &a, &t).is_err());
    assert!(e.enforce("word_boundary_or", &ctx_with("u", None, &["order"], None), &t).is_ok());
    assert!(e.enforce("word_boundary_or", &ctx_with("u", None, &["der"], None), &t).is_err());
    assert!(e.enforce("word_boundary_and", &ctx_with("u", None, &["android"], None), &t).is_ok());
    assert!(e.enforce("word_boundary_and", &ctx_with("u", None, &["roid"], None), &t).is_err());
    assert!(e.enforce("at_allow", &ctx_with("u", None, &[], None), &t).is_ok());

    // Cycles terminate without stack overflow and ALWAYS fail closed, including odd negation cycles.
    for cyc in ["cyc_self", "cyc_a", "cyc_or", "cyc_and", "cyc_paren", "cyc_not"] {
        assert!(e.enforce(cyc, &a, &t).is_err(), "cycle {cyc} must fail closed");
    }
    let admin = ctx_with("u-admin", Some("p-admin"), &["admin"], None);
    let sys_admin = ctx_with("u-sys", None, &["admin"], Some("all"));
    assert!(e.enforce("cyc_not", &admin, &t).is_err(), "admin must not bypass cyc_not");
    assert!(e.enforce("chain_16", &a, &t).is_ok());
    assert!(e.enforce("chain_17", &a, &t).is_err());

    // Negation over unknown/malformed/cyclic expressions must fail closed (None -> false).
    let neg_yaml = r#"
"neg_cyc": "not rule:cyc_not"
"neg_triple": "not (not (not rule:cyc_not))"
"neg_unknown_alias": "not rule:nonexistent_alias"
"neg_unknown_atom": "not mystery_check:value"
"neg_unbalanced": "not (role:a"
"neg_empty_role": "not role:"
"neg_empty_scope": "not system_scope:"
"neg_bad_field": "not field:networks:no_equals"
"neg_bad_proj": "not project_id:wrong"
"neg_bad_user": "not user_id:wrong"
"sys_only": "system_admin"
"sys_alias": "rule:system_admin"
"override_role": "role:auditor"
"cyc_not": "not rule:cyc_not"
"#;
    let ne = PolicyEnforcer::from_yaml_str(neg_yaml).unwrap();
    for rule in [
        "neg_cyc",
        "neg_triple",
        "neg_unknown_alias",
        "neg_unknown_atom",
        "neg_unbalanced",
        "neg_empty_role",
        "neg_empty_scope",
        "neg_bad_field",
        "neg_bad_proj",
        "neg_bad_user",
    ] {
        assert!(ne.enforce(rule, &a, &t).is_err(), "{rule} must fail closed for member");
        assert!(ne.enforce(rule, &admin, &t).is_err(), "{rule} must fail closed for admin");
    }

    // No enforce() fast-path bypass for admin/service on system_admin or explicit overrides.
    let service = ctx_with("u-svc", Some("p-svc"), &["service"], None);
    assert!(ne.enforce("sys_only", &admin, &t).is_err());
    assert!(ne.enforce("sys_only", &service, &t).is_err());
    assert!(ne.enforce("sys_only", &sys_admin, &t).is_ok());
    assert!(ne.enforce("sys_alias", &admin, &t).is_err());
    assert!(ne.enforce("sys_alias", &sys_admin, &t).is_ok());
    assert!(ne.enforce("override_role", &admin, &t).is_err());
    assert!(ne.enforce("override_role", &service, &t).is_err());
    assert!(ne.enforce("override_role", &ctx_with("u-aud", None, &["auditor"], None), &t).is_ok());
}

#[test]
fn builtin_rule_aliases_scope_identity_field_and_fail_closed_checks() {
    let yaml = r##"
"r_member": "rule:project_member"
"r_reader": "rule:project_reader"
"r_owner": "rule:owner"
"r_unknown": "rule:nonexistent_alias"
"r_scope": "system_scope:all"
"r_proj": "project_id:%(project_id)s"
"r_proj_bad_rhs": "project_id:wrong"
"r_tenant": "tenant_id:%(project_id)s"
"r_user": "user_id:%(user_id)s"
"r_user_bad_rhs": "user_id:wrong"
"r_field": "field:networks:router:external=True"
"r_unknown_atom": "mystery_check:value"
"##;
    let e = PolicyEnforcer::from_yaml_str(yaml).unwrap();
    let member_p1 = ctx_with("u-1", Some("p-1"), &["member"], None);
    let reader_p1 = ctx_with("u-1", Some("p-1"), &["reader"], None);
    let guest_p1 = ctx_with("u-1", Some("p-1"), &["guest"], None);
    let scoped = ctx_with("u-1", Some("p-1"), &["reader"], Some("all"));
    let proj_scoped = ctx_with("u-1", Some("p-1"), &["reader"], Some("project"));

    let t_p1 = PolicyTarget::default().with("project_id", "p-1").with("user_id", "u-1");
    let t_p2 = PolicyTarget::default().with("project_id", "p-2").with("user_id", "u-2");
    let t_empty = PolicyTarget::default();

    // rule:project_member
    assert!(e.enforce("r_member", &member_p1, &t_p1).is_ok());
    assert!(e.enforce("r_member", &member_p1, &t_p2).is_err());
    assert!(e.enforce("r_member", &reader_p1, &t_p1).is_err());
    assert!(e.enforce("r_member", &member_p1, &t_empty).is_ok());

    // rule:project_reader
    assert!(e.enforce("r_reader", &reader_p1, &t_p1).is_ok());
    assert!(e.enforce("r_reader", &reader_p1, &t_p2).is_err());
    assert!(e.enforce("r_reader", &guest_p1, &t_p1).is_err());
    assert!(e.enforce("r_reader", &reader_p1, &t_empty).is_ok());

    // rule:owner
    assert!(e.enforce("r_owner", &guest_p1, &t_p1).is_ok());
    assert!(e.enforce("r_owner", &guest_p1, &t_p2).is_err());
    assert!(e.enforce("r_owner", &guest_p1, &t_empty).is_err());

    // unknown alias fails closed
    assert!(e.enforce("r_unknown", &member_p1, &t_p1).is_err());

    // system_scope
    assert!(e.enforce("r_scope", &scoped, &t_empty).is_ok());
    assert!(e.enforce("r_scope", &proj_scoped, &t_empty).is_err());
    assert!(e.enforce("r_scope", &reader_p1, &t_empty).is_err());

    // project_id / tenant_id / user_id substitution
    assert!(e.enforce("r_proj", &guest_p1, &t_p1).is_ok());
    assert!(e.enforce("r_proj", &guest_p1, &t_p2).is_err());
    assert!(e.enforce("r_proj", &guest_p1, &t_empty).is_err());
    assert!(e.enforce("r_proj_bad_rhs", &guest_p1, &t_p1).is_err());
    assert!(e.enforce("r_tenant", &guest_p1, &t_p1).is_ok());
    assert!(e.enforce("r_tenant", &guest_p1, &t_p2).is_err());
    assert!(e.enforce("r_user", &guest_p1, &t_p1).is_ok());
    assert!(e.enforce("r_user", &guest_p1, &t_p2).is_err());
    assert!(e.enforce("r_user", &guest_p1, &t_empty).is_err());
    assert!(e.enforce("r_user_bad_rhs", &guest_p1, &t_p1).is_err());

    // field:networks:router:external=True
    assert!(
        e.enforce("r_field", &guest_p1, &PolicyTarget::default().with("router:external", "true"))
            .is_ok()
    );
    assert!(
        e.enforce("r_field", &guest_p1, &PolicyTarget::default().with("router:external", "false"))
            .is_err()
    );
    assert!(e.enforce("r_field", &guest_p1, &t_empty).is_err());

    // unknown atom fails closed
    assert!(e.enforce("r_unknown_atom", &member_p1, &t_p1).is_err());
}
