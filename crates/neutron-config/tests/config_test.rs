use neutron_config::{IniDocument, NeutronConfig, normalize_db_url};

#[test]
fn parses_neutron_and_ml2_ini_without_hardcoding() {
    let neutron_ini = r#"
[DEFAULT]
bind_host = 127.0.0.1
bind_port = 9696
core_plugin = ml2
service_plugins = qos,trunk,ovn-vpnaas,ovn-router
global_physnet_mtu = 1450

[database]
connection = mysql+pymysql://neutron:secret@db.internal:3306/neutron?charset=utf8&ssl_ca=/etc/ssl/ca.crt

[keystone_authtoken]
www_authenticate_uri = https://keystone.example.org:5000/

[quotas]
quota_network = -1
quota_port = 1000
"#;
    let ml2_ini = r#"
[ml2]
type_drivers = flat,vlan,geneve
tenant_network_types = geneve
mechanism_drivers = ovn

[ovn]
ovn_nb_connection = tcp:10.0.0.1:6641,tcp:10.0.0.2:6641
ovn_sb_connection = tcp:10.0.0.1:6642,tcp:10.0.0.2:6642
"#;
    let mut doc = IniDocument::parse(neutron_ini);
    doc.merge(IniDocument::parse(ml2_ini));
    let cfg = NeutronConfig::from_ini(&doc);

    assert_eq!(cfg.bind_addr, "127.0.0.1:9696");
    assert_eq!(cfg.database_url, "mysql://neutron:secret@db.internal:3306/neutron");
    assert_eq!(cfg.database_ssl_ca.as_deref(), Some("/etc/ssl/ca.crt"));
    assert_eq!(cfg.keystone_auth_url, "https://keystone.example.org:5000");
    assert_eq!(cfg.service_plugins, vec!["qos", "trunk", "ovn-vpnaas", "ovn-router"]);
    assert_eq!(cfg.ovn_nb_connections.len(), 2);
    assert_eq!(cfg.ovn_sb_connections.len(), 2);
    assert_eq!(cfg.global_physnet_mtu, 1450);
    assert_eq!(cfg.quota_defaults.network, -1);
    assert_eq!(cfg.quota_defaults.port, 1000);
}

#[test]
fn normalizes_sqlalchemy_connection_string() {
    let (url, ca) = normalize_db_url("mysql+pymysql://u:p@h:3306/db?charset=utf8&ssl_ca=/a/b.pem");
    assert_eq!(url, "mysql://u:p@h:3306/db");
    assert_eq!(ca.as_deref(), Some("/a/b.pem"));
}
