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

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn applies_env_overrides_for_upstream_options() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: serialized via ENV_LOCK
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

#[test]
fn parses_comments_brackets_bools_and_u32_in_ini_document() {
    let ini = r#"
# hash comment
; semicolon comment
[sec]
flag_true = yes
flag_false = off
flag_invalid = maybe
count = 42
bad_line_with_bracket = [not-a-section]
key_with_eq = [prefix=val
"#;
    let doc = IniDocument::parse(ini);
    assert_eq!(doc.get_bool("sec", "flag_true"), Some(true));
    assert_eq!(doc.get_bool("sec", "flag_false"), Some(false));
    assert_eq!(doc.get_bool("sec", "flag_invalid"), None);
    assert_eq!(doc.get_u32("sec", "count"), Some(42));
    assert_eq!(doc.get_u32("sec", "flag_invalid"), None);
    // Ensure `#`/`[`/`=` lines weren't misparsed as sections
    assert_eq!(doc.get("sec", "bad_line_with_bracket"), Some("[not-a-section]"));
    assert_eq!(doc.get("sec", "key_with_eq"), Some("[prefix=val"));
    // Comment lines with '=' must be ignored
    let with_comment_kv = IniDocument::parse("# ignored_hash = 1\n; ignored_semi = 2\n[s]\nk = v\n");
    assert_eq!(with_comment_kv.get("default", "# ignored_hash"), None);
    assert_eq!(with_comment_kv.get("default", "; ignored_semi"), None);
    assert_eq!(with_comment_kv.get("s", "k"), Some("v"));
}

#[test]
fn from_ini_preserves_defaults_for_empty_fields_and_zero_pagination() {
    let ini = r#"
[DEFAULT]
pagination_max_limit = 0
transport_url =
control_exchange =
host =
state_path =
nova_metadata_protocol =
metadata_proxy_shared_secret =
metadata_proxy_socket =
auth_ca_cert =

[ml2]
type_drivers =
tenant_network_types =
mechanism_drivers =

[ml2_type_flat]
flat_networks =

[ml2_type_vlan]
network_vlan_ranges =

[ml2_type_geneve]
vni_ranges =

[ml2_type_vxlan]
vni_ranges =

[ovs]
ovsdb_connection =
integration_bridge =
"#;
    let doc = IniDocument::parse(ini);
    let cfg = NeutronConfig::from_ini(&doc);
    let d = NeutronConfig::default();

    assert_eq!(cfg.type_drivers, d.type_drivers);
    assert_eq!(cfg.tenant_network_types, d.tenant_network_types);
    assert_eq!(cfg.mechanism_drivers, d.mechanism_drivers);
    assert_eq!(cfg.flat_networks, d.flat_networks);
    assert_eq!(cfg.network_vlan_ranges, d.network_vlan_ranges);
    assert_eq!(cfg.geneve_vni_ranges, d.geneve_vni_ranges);
    assert_eq!(cfg.vxlan_vni_ranges, d.vxlan_vni_ranges);
    assert_eq!(cfg.pagination_max_limit, None);
    assert_eq!(cfg.transport_url, None);
    assert_eq!(cfg.control_exchange, d.control_exchange);
    assert_eq!(cfg.host, None);
    assert_eq!(cfg.metadata_agent.state_path, d.metadata_agent.state_path);
    assert_eq!(
        cfg.metadata_agent.nova_metadata_protocol,
        d.metadata_agent.nova_metadata_protocol
    );
    assert_eq!(cfg.metadata_agent.metadata_proxy_shared_secret, None);
    assert_eq!(
        cfg.metadata_agent.metadata_proxy_socket,
        d.metadata_agent.metadata_proxy_socket
    );
    assert_eq!(cfg.metadata_agent.auth_ca_cert, None);
    assert_eq!(
        cfg.metadata_agent.ovsdb_connection,
        d.metadata_agent.ovsdb_connection
    );
    assert_eq!(cfg.metadata_agent.ovn_bridge, d.metadata_agent.ovn_bridge);

    // Populated non-empty values override defaults
    let populated = IniDocument::parse(
        r#"
[DEFAULT]
transport_url = rabbit://user:pass@mq.example.test:5672/
control_exchange = custom-ex
host = net-node-1
state_path = /custom/state
nova_metadata_protocol = HTTPS
metadata_proxy_shared_secret = s3cr3t
metadata_proxy_socket = /custom/meta.sock
auth_ca_cert = /custom/ca.pem
pagination_max_limit = 1

[ml2]
type_drivers = vlan,geneve
tenant_network_types = vlan
mechanism_drivers = ovn,linuxbridge

[ml2_type_flat]
flat_networks = physnet1

[ml2_type_vlan]
network_vlan_ranges = physnet1:100:200

[ml2_type_geneve]
vni_ranges = 10:20

[ml2_type_vxlan]
vni_ranges = 30:40

[ovs]
ovsdb_connection = tcp:10.0.0.5:6640
integration_bridge = br-custom
"#,
    );
    let pcfg = NeutronConfig::from_ini(&populated);
    assert_eq!(pcfg.type_drivers, vec!["vlan", "geneve"]);
    assert_eq!(pcfg.tenant_network_types, vec!["vlan"]);
    assert_eq!(pcfg.mechanism_drivers, vec!["ovn", "linuxbridge"]);
    assert_eq!(pcfg.flat_networks, vec!["physnet1"]);
    assert_eq!(pcfg.network_vlan_ranges, vec!["physnet1:100:200"]);
    assert_eq!(pcfg.geneve_vni_ranges, vec!["10:20"]);
    assert_eq!(pcfg.vxlan_vni_ranges, vec!["30:40"]);
    assert_eq!(pcfg.pagination_max_limit, Some(1));
    assert_eq!(
        pcfg.transport_url.as_deref(),
        Some("rabbit://user:pass@mq.example.test:5672/")
    );
    assert_eq!(pcfg.control_exchange, "custom-ex");
    assert_eq!(pcfg.host.as_deref(), Some("net-node-1"));
    assert_eq!(pcfg.metadata_agent.state_path, "/custom/state");
    assert_eq!(pcfg.metadata_agent.nova_metadata_protocol, "https");
    assert_eq!(
        pcfg.metadata_agent.metadata_proxy_shared_secret.as_deref(),
        Some("s3cr3t")
    );
    assert_eq!(
        pcfg.metadata_agent.metadata_proxy_socket,
        "/custom/meta.sock"
    );
    assert_eq!(
        pcfg.metadata_agent.auth_ca_cert.as_deref(),
        Some("/custom/ca.pem")
    );
    assert_eq!(pcfg.metadata_agent.ovsdb_connection, "tcp:10.0.0.5:6640");
    assert_eq!(pcfg.metadata_agent.ovn_bridge, "br-custom");
}

#[test]
fn applies_all_remaining_env_overrides_and_resolved_host() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let vars = [
        ("NEUTRON_OVN_NB_CONNECTION", "tcp:10.0.0.1:6641, ,tcp:10.0.0.2:6641"),
        ("NEUTRON_OVN_SB_CONNECTION", "tcp:10.0.0.1:6642,,tcp:10.0.0.2:6642"),
        ("NEUTRON_CORS_ALLOWED_ORIGINS", "https://a.example.test, ,https://b.example.test"),
        ("NEUTRON_SERVICE_PROVIDERS", "SP1, ,SP2"),
        ("NEUTRON_PAGINATION_MAX_LIMIT", "0"),
        ("NEUTRON_TRANSPORT_URL", "rabbit://mq.example.test/"),
        ("NEUTRON_HOST", "env-host"),
        ("NEUTRON_CONTROL_EXCHANGE", "ex2"),
        ("NEUTRON_METADATA_PROXY_SOCKET", "/run/meta.sock"),
        ("NEUTRON_METADATA_PROXY_SHARED_SECRET", "tok"),
        ("NEUTRON_NOVA_METADATA_HOST", "meta.example.test"),
        ("NEUTRON_NOVA_METADATA_PROTOCOL", "HTTPS"),
        ("NEUTRON_HAPROXY_IMAGE", "registry.example.test/haproxy:latest"),
        ("NEUTRON_PODMAN_SOCKET", "/run/custom-podman.sock"),
    ];
    // SAFETY: scoped env var mutation in a single test function
    unsafe {
        for (k, v) in vars {
            std::env::set_var(k, v);
        }
    }

    let mut cfg = NeutronConfig::default();
    cfg.pagination_max_limit = Some(50);
    cfg.apply_env_overrides();

    assert_eq!(cfg.ovn_nb_connections, vec!["tcp:10.0.0.1:6641", "tcp:10.0.0.2:6641"]);
    assert_eq!(cfg.ovn_sb_connections, vec!["tcp:10.0.0.1:6642", "tcp:10.0.0.2:6642"]);
    assert_eq!(
        cfg.cors_allowed_origins,
        vec!["https://a.example.test", "https://b.example.test"]
    );
    assert_eq!(cfg.service_providers, vec!["SP1", "SP2"]);
    assert_eq!(cfg.pagination_max_limit, None);
    assert_eq!(cfg.transport_url.as_deref(), Some("rabbit://mq.example.test/"));
    assert_eq!(cfg.host.as_deref(), Some("env-host"));
    assert_eq!(cfg.control_exchange, "ex2");
    assert_eq!(cfg.metadata_agent.metadata_proxy_socket, "/run/meta.sock");
    assert_eq!(
        cfg.metadata_agent.metadata_proxy_shared_secret.as_deref(),
        Some("tok")
    );
    assert_eq!(cfg.metadata_agent.nova_metadata_host, "meta.example.test");
    assert_eq!(cfg.metadata_agent.nova_metadata_protocol, "https");
    assert_eq!(
        cfg.metadata_agent.haproxy_image.as_deref(),
        Some("registry.example.test/haproxy:latest")
    );
    assert_eq!(cfg.metadata_agent.podman_socket, "/run/custom-podman.sock");
    assert_eq!(cfg.resolved_host(), "env-host");

    // Empty NEUTRON_HOST falls back to self.host, then system hostname
    unsafe {
        std::env::set_var("NEUTRON_HOST", "   ");
        for (k, _) in vars {
            if k != "NEUTRON_HOST" {
                std::env::remove_var(k);
            }
        }
    }
    cfg.host = Some("cfg-host".into());
    assert_eq!(cfg.resolved_host(), "cfg-host");
    cfg.host = Some("   ".into());
    let sys_host = cfg.resolved_host();
    assert!(!sys_host.is_empty());

    // Blank env overrides must not clobber existing values
    let blank_vars = [
        "NEUTRON_TRANSPORT_URL",
        "NEUTRON_HOST",
        "NEUTRON_CONTROL_EXCHANGE",
        "NEUTRON_METADATA_PROXY_SOCKET",
        "NEUTRON_METADATA_PROXY_SHARED_SECRET",
        "NEUTRON_NOVA_METADATA_HOST",
        "NEUTRON_NOVA_METADATA_PROTOCOL",
        "NEUTRON_HAPROXY_IMAGE",
        "NEUTRON_PODMAN_SOCKET",
    ];
    unsafe {
        for k in blank_vars {
            std::env::set_var(k, "   ");
        }
    }
    let mut kept = NeutronConfig::default();
    kept.host = Some("keep-host".into());
    kept.transport_url = Some("rabbit://keep/".into());
    kept.metadata_agent.metadata_proxy_shared_secret = Some("keep-secret".into());
    kept.metadata_agent.haproxy_image = Some("keep-img".into());
    kept.apply_env_overrides();
    assert_eq!(kept.host.as_deref(), Some("keep-host"));
    assert_eq!(kept.transport_url.as_deref(), Some("rabbit://keep/"));
    assert_eq!(kept.control_exchange, "neutron");
    assert_eq!(kept.metadata_agent.metadata_proxy_socket, "/var/lib/neutron/metadata_proxy");
    assert_eq!(
        kept.metadata_agent.metadata_proxy_shared_secret.as_deref(),
        Some("keep-secret")
    );
    assert_eq!(kept.metadata_agent.nova_metadata_host, "");
    assert_eq!(kept.metadata_agent.nova_metadata_protocol, "http");
    assert_eq!(kept.metadata_agent.haproxy_image.as_deref(), Some("keep-img"));
    assert_eq!(kept.metadata_agent.podman_socket, "/run/podman/podman.sock");
    unsafe {
        for k in blank_vars {
            std::env::remove_var(k);
        }
    }
}

#[test]
fn load_files_merges_neutron_and_ml2_and_normalizes_query_params() {
    let dir = std::env::temp_dir().join(format!("neutron-cfg-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let n_path = dir.join("neutron.conf");
    let m_path = dir.join("ml2_conf.ini");
    std::fs::write(&n_path, "[DEFAULT]\nbind_port = 9797\n").unwrap();
    std::fs::write(&m_path, "[ovn]\novn_metadata_enabled = true\n").unwrap();

    let cfg = NeutronConfig::load_files(&n_path, Some(&m_path)).unwrap();
    assert_eq!(cfg.bind_addr, "0.0.0.0:9797");
    assert!(cfg.ovn_metadata_enabled);
    let _ = std::fs::remove_dir_all(&dir);

    let (url, ca) = normalize_db_url("mariadb+pymysql://u:p@h:3306/db?&timeout=5&charset=utf8&ssl_ca=/c.pem&");
    assert_eq!(url, "mysql://u:p@h:3306/db?timeout=5");
    assert_eq!(ca.as_deref(), Some("/c.pem"));
}
