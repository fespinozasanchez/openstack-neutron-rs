use std::fs;
use std::path::PathBuf;

fn repo_file(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

fn fn_body<'a>(src: &'a str, sig: &str) -> &'a str {
    let start = src
        .find(sig)
        .unwrap_or_else(|| panic!("signature not found: {sig}"));
    let after = &src[start..];
    let brace = after.find('{').expect("missing opening brace");
    let mut depth = 0usize;
    for (idx, ch) in after[brace..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &after[brace..=brace + idx];
                }
            }
            _ => {}
        }
    }
    panic!("unclosed brace for: {sig}");
}

#[test]
fn delete_network_cleans_children_and_propagates_errors() {
    let src = repo_file("src/repositories/networks.rs");
    let body = fn_body(&src, "pub async fn delete_network(");
    for tbl in [
        "networkdnsdomains",
        "qos_network_policy_bindings",
        "networkdhcpagentbindings",
        "bgp_speaker_network_bindings",
    ] {
        assert!(body.contains(tbl), "delete_network missing cleanup for {tbl}");
    }
    assert!(body.contains("self.disassociate_floatingips_by_port(&pid).await?"));
    assert!(body.contains("self.delete_port(&pid).await?"));
    assert!(body.contains("self.delete_subnet(&sid).await?"));
    assert!(!body.contains("let _ ="), "delete_network must not swallow DB errors");
    assert!(
        !body.contains(".unwrap_or_default()"),
        "delete_network must not swallow query failures"
    );
}

#[test]
fn delete_port_checks_fk_conflicts_and_cleans_children() {
    let src = repo_file("src/repositories/ports.rs");
    let guard_body = fn_body(&src, "pub async fn ensure_port_deletable(");
    for needle in [
        "FROM trunks WHERE port_id = ?",
        "FROM subports WHERE port_id = ?",
        "FROM routerports WHERE port_id = ?",
    ] {
        assert!(guard_body.contains(needle), "ensure_port_deletable missing: {needle}");
    }
    let body = fn_body(&src, "pub(crate) async fn delete_port_internal(");
    assert!(body.contains("self.ensure_port_deletable("), "delete_port_internal must call ensure_port_deletable");
    for needle in [
        "DELETE FROM extradhcpopts WHERE port_id = ?",
        "DELETE FROM portdnses WHERE port_id = ?",
        "DELETE FROM qos_port_policy_bindings WHERE port_id = ?",
    ] {
        assert!(body.contains(needle), "delete_port_internal missing: {needle}");
    }
    assert!(!body.contains("let _ ="), "delete_port_internal must not swallow DB errors");
}

#[test]
fn delete_subnet_subnetpool_and_address_scope_enforce_guards() {
    let src = repo_file("src/repositories/subnets.rs");

    let del_sub = fn_body(&src, "pub async fn delete_subnet(");
    assert!(del_sub.contains("DELETE FROM subnet_service_types WHERE subnet_id = ?"));
    assert!(del_sub.contains("DELETE FROM subnet_dns_publish_fixed_ips WHERE subnet_id = ?"));
    assert!(!del_sub.contains("let _ ="), "delete_subnet must not swallow DB errors");

    let del_sp = fn_body(&src, "pub async fn delete_subnetpool(");
    assert!(del_sp.contains("FROM subnets WHERE subnetpool_id = ?"));
    assert!(del_sp.contains("DELETE FROM subnetpoolrbacs WHERE object_id = ?"));
    assert!(!del_sp.contains("let _ ="), "delete_subnetpool must not swallow DB errors");

    let del_as = fn_body(&src, "pub async fn delete_address_scope(");
    assert!(del_as.contains("FROM subnetpools WHERE address_scope_id = ?"));
    assert!(del_as.contains("DELETE FROM addressscoperbacs WHERE object_id = ?"));
}

#[test]
fn router_update_preserves_enable_snat_and_delete_checks_conflicts() {
    let src = repo_file("src/repositories/routers.rs");

    let upd = fn_body(&src, "pub async fn update_router(");
    assert!(
        upd.contains("SELECT enable_snat FROM routers WHERE id = ?"),
        "update_router must preserve existing enable_snat when external_gateway_info is omitted"
    );
    assert!(!upd.contains("let mut enable_snat = true;"));

    let del = fn_body(&src, "pub async fn delete_router(");
    for needle in [
        "FROM floatingips WHERE router_id = ?",
        "FROM vpnservices WHERE router_id = ?",
        "DELETE FROM routerl3agentbindings WHERE router_id = ?",
        "DELETE FROM conntrack_helpers WHERE router_id = ?",
        "DELETE FROM ndp_proxies WHERE router_id = ?",
    ] {
        assert!(del.contains(needle), "delete_router missing: {needle}");
    }
    assert!(!del.contains("let _ ="), "delete_router must not swallow DB errors");
}

#[test]
fn delete_security_group_protects_default_and_returns_remote_rules() {
    let src = repo_file("src/repositories/security_groups.rs");
    let body = fn_body(&src, "pub async fn delete_security_group(");
    assert!(
        src.contains("pub async fn delete_security_group(&self, id: &str) -> Result<Vec<(String, String)>, DbError>"),
        "delete_security_group must return deleted remote rule (id, sg_id) pairs"
    );
    assert!(body.contains("FROM default_security_group WHERE security_group_id = ?"));
    assert!(body.contains("WHERE remote_group_id = ? AND security_group_id != ?"));
    assert!(!body.contains("let _ ="), "delete_security_group must not swallow DB errors");

    let handler_src = repo_file("../neutron-api/src/handlers/security_groups.rs");
    let handler_body = fn_body(&handler_src, "pub async fn delete_security_group(");
    assert!(handler_body.contains("sync_sg_rule_delete(&rule_id, &rule_sg_id)"));
}

#[test]
fn delete_qos_policy_checks_bindings_and_cleans_default() {
    let src = repo_file("src/repositories/qos_trunk.rs");
    let body = fn_body(&src, "pub async fn delete_qos_policy(");
    for needle in [
        "qos_network_policy_bindings",
        "qos_port_policy_bindings",
        "qos_fip_policy_bindings",
        "DELETE FROM qos_policies_default WHERE qos_policy_id = ?",
    ] {
        assert!(body.contains(needle), "delete_qos_policy missing: {needle}");
    }
    assert!(!body.contains("let _ ="), "delete_qos_policy must not swallow DB errors");
}

#[test]
fn vpnaas_bgp_fwaas_and_flavor_deletes_check_conflicts() {
    let vpn_src = repo_file("src/repositories/vpnaas_advanced.rs");
    assert!(
        fn_body(&vpn_src, "pub async fn delete_vpnservice(")
            .contains("FROM ipsec_site_connections WHERE vpnservice_id = ?")
    );
    assert!(
        fn_body(&vpn_src, "pub async fn delete_ikepolicy(")
            .contains("FROM ipsec_site_connections WHERE ikepolicy_id = ?")
    );
    assert!(
        fn_body(&vpn_src, "pub async fn delete_ipsecpolicy(")
            .contains("FROM ipsec_site_connections WHERE ipsecpolicy_id = ?")
    );
    let epg = fn_body(&vpn_src, "pub async fn delete_vpn_endpoint_group(");
    assert!(epg.contains("local_ep_group_id = ? OR peer_ep_group_id = ?"));
    assert!(!epg.contains("let _ ="));

    assert!(
        fn_body(&vpn_src, "pub async fn delete_bgp_peer(")
            .contains("FROM bgp_speaker_peer_bindings WHERE bgp_peer_id = ?")
    );
    let fwp = fn_body(&vpn_src, "pub async fn delete_firewall_policy(");
    assert!(fwp.contains("FROM firewall_groups_v2"));
    assert!(fwp.contains("DELETE FROM firewall_policy_rule_associations_v2 WHERE firewall_policy_id = ?"));
    assert!(
        fn_body(&vpn_src, "pub async fn delete_firewall_rule(")
            .contains("FROM firewall_policy_rule_associations_v2 WHERE firewall_rule_id = ?")
    );

    let rbac_src = repo_file("src/repositories/rbac_quotas.rs");
    let flav = fn_body(&rbac_src, "pub async fn delete_flavor(");
    assert!(flav.contains("FROM routers WHERE flavor_id = ?"));
    assert!(!flav.contains("let _ ="));
}

#[test]
fn floatingip_resolves_router_by_target_subnet_without_cross_tenant_leak() {
    let routers_src = repo_file("src/repositories/routers.rs");
    let resolver = fn_body(&routers_src, "async fn resolve_router_for_floatingip(");
    assert!(resolver.contains("FROM routerports rp"));
    assert!(resolver.contains("JOIN ports p ON p.id = rp.port_id"));
    assert!(resolver.contains("JOIN ipallocations ia ON ia.port_id = p.id"));
    assert!(resolver.contains("JOIN ports gw_port ON gw_port.device_id = rp.router_id"));
    assert!(resolver.contains("p.network_id = ?"));
    assert!(resolver.contains("ia.subnet_id = ?"));
    assert!(resolver.contains("gw_port.network_id = ?"));
    assert!(resolver.contains("gw_port.device_owner = 'network:router_gateway'"));
    assert!(resolver.contains("'network:router_interface'"));
    assert!(resolver.contains("subnet_gw_ip.as_deref() == Some(iface_ip.as_str())"));
    assert!(resolver.contains("is not reachable from subnet"));

    let create_fip = fn_body(&routers_src, "pub async fn create_floatingip(");
    assert!(create_fip.contains("resolve_router_for_floatingip("));
    assert!(create_fip.contains("delete_port(&fip_port.id)"));

    let update_fip = fn_body(&routers_src, "pub async fn update_floatingip(");
    assert!(update_fip.contains("resolve_router_for_floatingip("));
}
