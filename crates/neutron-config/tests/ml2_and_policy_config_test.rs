use neutron_config::{IniDocument, NeutronConfig};

#[test]
fn parses_policy_file_ml2_gre_local_and_metadata_socket_mode() {
    let ini = IniDocument::parse(
        r#"
[DEFAULT]
metadata_proxy_socket_mode = 0660
metadata_sync_interval = 30

[oslo_policy]
policy_file = /etc/neutron/policy.yaml

[ml2]
type_drivers = local,flat,vlan,gre,vxlan,geneve
mechanism_drivers = ovn,openvswitch,sriovnicswitch

[ml2_type_gre]
tunnel_id_ranges = 100:200,500:600

[ml2_type_local]
"#,
    );
    let cfg = NeutronConfig::from_ini(&ini);
    assert_eq!(cfg.policy_file.as_deref(), Some("/etc/neutron/policy.yaml"));
    assert_eq!(cfg.gre_tunnel_id_ranges, vec!["100:200", "500:600"]);
    assert!(cfg.ml2_type_local_enabled);
    assert_eq!(
        cfg.mechanism_drivers,
        vec!["ovn", "openvswitch", "sriovnicswitch"]
    );
    assert_eq!(cfg.metadata_agent.metadata_proxy_socket_mode, Some(0o660));
    assert_eq!(cfg.metadata_agent.sync_interval_secs, 30);
}
