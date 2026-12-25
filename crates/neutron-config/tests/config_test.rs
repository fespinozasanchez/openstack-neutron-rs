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

#[test]
fn parses_case_insensitive_sections_and_upstream_options() {
    let ini = r#"
[default]
bind_host = 0.0.0.0
bind_port = 9696
base_mac = fa:16:3e:aa:bb:cc
pagination_max_limit = 500
default_availability_zones = az1,az2

[QUOTAS]
quota_network = 42
quota_subnet = 84
quota_port = 250

[KEYSTONE_AUTHTOKEN]
auth_url = https://keystone.test:5000/v3/
token_cache_time = 300

[SERVICE_PROVIDERS]
service_provider = VPN:strongswan:neutron_vpnaas.services.vpn.service_drivers.ipsec.IPsecVPNDriver:default
service_provider = L3_ROUTER_NAT:ovn:neutron.services.ovn_l3.plugin.OVNL3RouterPlugin:default

[OVN]
ovn_nb_connection = tcp:10.0.0.10:6641
ovn_sb_connection = tcp:10.0.0.10:6642
ovsdb_connection_timeout = 15
ovn_metadata_enabled = true
ovn_sb_private_key = /etc/ovn/sb.key
ovn_sb_certificate = /etc/ovn/sb.crt
ovn_sb_ca_cert = /etc/ovn/ca.crt
"#;
    let doc = IniDocument::parse(ini);
    let cfg = NeutronConfig::from_ini(&doc);

    assert_eq!(cfg.quota_defaults.network, 42);
    assert_eq!(cfg.quota_defaults.subnet, 84);
    assert_eq!(cfg.quota_defaults.port, 250);
    assert_eq!(cfg.base_mac, "fa:16:3e:aa:bb:cc");
    assert_eq!(cfg.pagination_max_limit, Some(500));
    assert_eq!(cfg.default_availability_zones, vec!["az1", "az2"]);
    assert_eq!(cfg.token_cache_ttl_secs, 300);
    assert_eq!(cfg.ovsdb_connection_timeout, 15);
    assert!(cfg.ovn_metadata_enabled);
    assert_eq!(cfg.service_providers.len(), 2);
    assert_eq!(cfg.ovn_sb_private_key.as_deref(), Some("/etc/ovn/sb.key"));
    assert_eq!(cfg.ovn_sb_certificate.as_deref(), Some("/etc/ovn/sb.crt"));
    assert_eq!(cfg.ovn_sb_ca_cert.as_deref(), Some("/etc/ovn/ca.crt"));
}

#[test]
fn applies_env_overrides_for_upstream_options() {
    // SAFETY: single-threaded env var mutation scoped to this test's unique keys
    unsafe {
        std::env::set_var("NEUTRON_BASE_MAC", "fa:16:3e:11:22:33");
        std::env::set_var("NEUTRON_PAGINATION_MAX_LIMIT", "200");
        std::env::set_var("NEUTRON_OVSDB_CONNECTION_TIMEOUT", "25");
        std::env::set_var("NEUTRON_TOKEN_CACHE_TIME", "120");
    }
    let mut cfg = NeutronConfig::default();
    cfg.apply_env_overrides();
    assert_eq!(cfg.base_mac, "fa:16:3e:11:22:33");
    assert_eq!(cfg.pagination_max_limit, Some(200));
    assert_eq!(cfg.ovsdb_connection_timeout, 25);
    assert_eq!(cfg.token_cache_ttl_secs, 120);
    unsafe {
        std::env::remove_var("NEUTRON_BASE_MAC");
        std::env::remove_var("NEUTRON_PAGINATION_MAX_LIMIT");
        std::env::remove_var("NEUTRON_OVSDB_CONNECTION_TIMEOUT");
        std::env::remove_var("NEUTRON_TOKEN_CACHE_TIME");
    }
}
