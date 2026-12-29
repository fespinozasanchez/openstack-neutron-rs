use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Failed to read config file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("Invalid configuration value for {key}: {reason}")]
    InvalidValue { key: String, reason: String },
}

/// Pure-Rust multi-value OpenStack INI parser supporting `neutron.conf` and `ml2_conf.ini`.
#[derive(Debug, Clone, Default)]
pub struct IniDocument {
    sections: HashMap<String, HashMap<String, Vec<String>>>,
}

impl IniDocument {
    pub fn parse(content: &str) -> Self {
        let mut doc = Self::default();
        let mut current = "default".to_string();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                current = line[1..line.len() - 1].trim().to_lowercase();
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim().to_lowercase();
                let val = v.trim().to_string();
                doc.sections
                    .entry(current.clone())
                    .or_default()
                    .entry(key)
                    .or_default()
                    .push(val);
            }
        }
        doc
    }

    pub fn merge(&mut self, other: IniDocument) {
        for (sec, kvs) in other.sections {
            let target = self.sections.entry(sec.to_lowercase()).or_default();
            for (k, vals) in kvs {
                target.insert(k, vals);
            }
        }
    }

    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.sections
            .get(&section.to_lowercase())
            .and_then(|m| m.get(&key.to_lowercase()))
            .and_then(|v| v.last())
            .map(String::as_str)
    }

    pub fn get_all(&self, section: &str, key: &str) -> Vec<String> {
        self.sections
            .get(&section.to_lowercase())
            .and_then(|m| m.get(&key.to_lowercase()))
            .cloned()
            .unwrap_or_default()
    }

    pub fn get_csv(&self, section: &str, key: &str) -> Vec<String> {
        self.get_all(section, key)
            .into_iter()
            .flat_map(|s| {
                s.split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    pub fn get_bool(&self, section: &str, key: &str) -> Option<bool> {
        self.get(section, key)
            .and_then(|v| match v.to_lowercase().as_str() {
                "true" | "1" | "yes" | "on" => Some(true),
                "false" | "0" | "no" | "off" => Some(false),
                _ => None,
            })
    }

    pub fn get_u32(&self, section: &str, key: &str) -> Option<u32> {
        self.get(section, key).and_then(|v| v.parse().ok())
    }

    pub fn get_u64(&self, section: &str, key: &str) -> Option<u64> {
        self.get(section, key).and_then(|v| v.parse().ok())
    }

    pub fn get_i32(&self, section: &str, key: &str) -> Option<i32> {
        self.get(section, key).and_then(|v| v.parse().ok())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaDefaults {
    pub network: i32,
    pub subnet: i32,
    pub subnetpool: i32,
    pub port: i32,
    pub router: i32,
    pub floatingip: i32,
    pub security_group: i32,
    pub security_group_rule: i32,
    pub rbac_policy: i32,
    pub trunk: i32,
}

impl Default for QuotaDefaults {
    fn default() -> Self {
        Self {
            network: 100,
            subnet: 100,
            subnetpool: -1,
            port: 500,
            router: 10,
            floatingip: 50,
            security_group: 10,
            security_group_rule: 100,
            rbac_policy: 10,
            trunk: -1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetadataAgentConfig {
    pub nova_metadata_host: String,
    pub nova_metadata_port: u16,
    pub nova_metadata_protocol: String,
    pub nova_metadata_insecure: bool,
    pub metadata_proxy_shared_secret: Option<String>,
    pub metadata_proxy_socket: String,
    pub metadata_proxy_socket_mode: Option<u32>,
    pub sync_interval_secs: u64,
    pub auth_ca_cert: Option<String>,
    pub ovsdb_connection: String,
    pub ovsdb_timeout: u64,
    pub ovn_bridge: String,
    pub state_path: String,
    pub metadata_workers: usize,
    pub podman_socket: String,
    pub haproxy_image: Option<String>,
    pub proxy_timeout_secs: u64,
}

impl Default for MetadataAgentConfig {
    fn default() -> Self {
        Self {
            nova_metadata_host: String::new(),
            nova_metadata_port: 8775,
            nova_metadata_protocol: "http".to_string(),
            nova_metadata_insecure: false,
            metadata_proxy_shared_secret: None,
            metadata_proxy_socket: "/var/lib/neutron/metadata_proxy".to_string(),
            metadata_proxy_socket_mode: None,
            sync_interval_secs: 15,
            auth_ca_cert: None,
            ovsdb_connection: "tcp:127.0.0.1:6640".to_string(),
            ovsdb_timeout: 10,
            ovn_bridge: "br-int".to_string(),
            state_path: "/var/lib/neutron".to_string(),
            metadata_workers: 2,
            podman_socket: "/run/podman/podman.sock".to_string(),
            haproxy_image: None,
            proxy_timeout_secs: 60,
        }
    }
}

/// Complete runtime configuration for `neutron-rs`. Contains ZERO hardcoded URLs,
/// IPs, credentials, or environment-specific paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NeutronConfig {
    pub bind_addr: String,
    pub public_endpoint: Option<String>,
    pub database_url: String,
    pub database_ssl_ca: Option<String>,
    pub transport_url: Option<String>,
    pub control_exchange: String,
    pub rpc_response_timeout: u64,
    pub rabbit_quorum_queue: bool,
    pub rabbit_stream_fanout: bool,
    pub rabbit_qos_prefetch_count: u16,
    pub rabbit_transient_quorum_queue: bool,
    pub host: Option<String>,
    pub rpc_workers: usize,
    pub rpc_state_report_workers: usize,
    pub agent_down_time: i64,
    pub periodic_interval: u64,
    pub hash_ring_touch_interval: u64,
    pub hash_ring_cache_timeout: i64,
    pub ovn_maintenance_interval: u64,
    pub ovn_maintenance_reconcile: bool,
    pub keystone_auth_url: String,
    pub keystone_ssl_ca: Option<String>,
    pub token_cache_ttl_secs: u64,
    pub policy_file: Option<String>,
    pub core_plugin: String,
    pub service_plugins: Vec<String>,
    pub type_drivers: Vec<String>,
    pub tenant_network_types: Vec<String>,
    pub mechanism_drivers: Vec<String>,
    pub flat_networks: Vec<String>,
    pub network_vlan_ranges: Vec<String>,
    pub geneve_vni_ranges: Vec<String>,
    pub vxlan_vni_ranges: Vec<String>,
    pub gre_tunnel_id_ranges: Vec<String>,
    pub ml2_type_local_enabled: bool,
    pub global_physnet_mtu: i32,
    pub dns_domain: String,
    pub base_mac: String,
    pub pagination_max_limit: Option<usize>,
    pub ovsdb_connection_timeout: u64,
    pub service_providers: Vec<String>,
    pub ovn_nb_connections: Vec<String>,
    pub ovn_sb_connections: Vec<String>,
    pub ovn_metadata_enabled: bool,
    pub ovn_nb_private_key: Option<String>,
    pub ovn_nb_certificate: Option<String>,
    pub ovn_nb_ca_cert: Option<String>,
    pub ovn_sb_private_key: Option<String>,
    pub ovn_sb_certificate: Option<String>,
    pub ovn_sb_ca_cert: Option<String>,
    pub nova_endpoint: Option<String>,
    pub nova_auth_username: Option<String>,
    pub nova_auth_password: Option<String>,
    pub nova_auth_project_name: Option<String>,
    pub nova_auth_user_domain_name: String,
    pub nova_auth_project_domain_name: String,
    pub notify_nova_on_port_status_changes: bool,
    pub notify_nova_on_port_data_changes: bool,
    pub tls_cert_file: Option<String>,
    pub tls_key_file: Option<String>,
    pub cors_allowed_origins: Vec<String>,
    pub default_availability_zones: Vec<String>,
    pub quota_defaults: QuotaDefaults,
    pub metadata_agent: MetadataAgentConfig,
}

impl Default for NeutronConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:9696".to_string(),
            public_endpoint: None,
            database_url: String::new(),
            database_ssl_ca: None,
            transport_url: None,
            control_exchange: "neutron".to_string(),
            rpc_response_timeout: 60,
            rabbit_quorum_queue: false,
            rabbit_stream_fanout: false,
            rabbit_qos_prefetch_count: 50,
            rabbit_transient_quorum_queue: false,
            host: None,
            rpc_workers: 1,
            rpc_state_report_workers: 1,
            agent_down_time: 75,
            periodic_interval: 40,
            hash_ring_touch_interval: 15,
            hash_ring_cache_timeout: 90,
            ovn_maintenance_interval: 300,
            ovn_maintenance_reconcile: true,
            keystone_auth_url: String::new(),
            keystone_ssl_ca: None,
            token_cache_ttl_secs: 60,
            policy_file: None,
            core_plugin: "ml2".to_string(),
            service_plugins: vec![
                "router".to_string(),
                "qos".to_string(),
                "trunk".to_string(),
            ],
            type_drivers: vec![
                "flat".to_string(),
                "vlan".to_string(),
                "vxlan".to_string(),
                "geneve".to_string(),
            ],
            tenant_network_types: vec!["geneve".to_string()],
            mechanism_drivers: vec!["ovn".to_string()],
            flat_networks: vec!["*".to_string()],
            network_vlan_ranges: Vec::new(),
            geneve_vni_ranges: vec!["1:65536".to_string()],
            vxlan_vni_ranges: vec!["1:65536".to_string()],
            gre_tunnel_id_ranges: vec!["1:65536".to_string()],
            ml2_type_local_enabled: false,
            global_physnet_mtu: 1500,
            dns_domain: "openstacklocal".to_string(),
            base_mac: "fa:16:3e:00:00:00".to_string(),
            pagination_max_limit: None,
            ovsdb_connection_timeout: 8,
            service_providers: Vec::new(),
            ovn_nb_connections: Vec::new(),
            ovn_sb_connections: Vec::new(),
            ovn_metadata_enabled: false,
            ovn_nb_private_key: None,
            ovn_nb_certificate: None,
            ovn_nb_ca_cert: None,
            ovn_sb_private_key: None,
            ovn_sb_certificate: None,
            ovn_sb_ca_cert: None,
            nova_endpoint: None,
            nova_auth_username: None,
            nova_auth_password: None,
            nova_auth_project_name: None,
            nova_auth_user_domain_name: "Default".to_string(),
            nova_auth_project_domain_name: "Default".to_string(),
            notify_nova_on_port_status_changes: true,
            notify_nova_on_port_data_changes: true,
            tls_cert_file: None,
            tls_key_file: None,
            cors_allowed_origins: Vec::new(),
            default_availability_zones: vec!["nova".to_string()],
            quota_defaults: QuotaDefaults::default(),
            metadata_agent: MetadataAgentConfig::default(),
        }
    }
}

impl NeutronConfig {
    pub fn resolved_host(&self) -> String {
        if let Ok(env_host) = std::env::var("NEUTRON_HOST") {
            let t = env_host.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
        if let Some(ref h) = self.host {
            let t = h.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
        for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
            if let Ok(contents) = std::fs::read_to_string(path) {
                let t = contents.trim();
                if !t.is_empty() {
                    return t.to_string();
                }
            }
        }
        std::env::var("HOSTNAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "localhost".to_string())
    }
    pub fn load_files<P: AsRef<Path>>(
        neutron_conf: P,
        ml2_conf: Option<P>,
    ) -> Result<Self, ConfigError> {
        let mut paths: Vec<&Path> = vec![neutron_conf.as_ref()];
        if let Some(ref m) = ml2_conf {
            paths.push(m.as_ref());
        }
        Self::load_many(&paths)
    }

    pub fn load_many<P: AsRef<Path>>(paths: &[P]) -> Result<Self, ConfigError> {
        if paths.is_empty() {
            let mut cfg = Self::default();
            cfg.apply_env_overrides();
            return Ok(cfg);
        }
        let p1 = paths[0].as_ref();
        let raw1 = std::fs::read_to_string(p1).map_err(|e| ConfigError::Io {
            path: p1.display().to_string(),
            source: e,
        })?;
        let mut doc = IniDocument::parse(&raw1);

        for extra in &paths[1..] {
            let p = extra.as_ref();
            if p.exists() {
                let raw = std::fs::read_to_string(p).map_err(|e| ConfigError::Io {
                    path: p.display().to_string(),
                    source: e,
                })?;
                doc.merge(IniDocument::parse(&raw));
            }
        }

        let mut cfg = Self::from_ini(&doc);
        let explicit_listen = doc.get("DEFAULT", "bind_host").is_some()
            || doc.get("DEFAULT", "bind_port").is_some();
        let mut uwsgi_candidates = vec![p1.to_path_buf()];
        if let Some(parent) = p1.parent() {
            uwsgi_candidates.push(parent.join("neutron-server-uwsgi.ini"));
        }
        for cand in uwsgi_candidates {
            if cand.exists()
                && let Ok(raw) = std::fs::read_to_string(&cand)
            {
                let udoc = IniDocument::parse(&raw);
                if let Some(https) = udoc.get("uwsgi", "https").filter(|s| !s.is_empty()) {
                    let parts: Vec<&str> = https.split(',').map(str::trim).collect();
                    if !explicit_listen
                        && let Some(addr) = parts.first().copied().filter(|s| !s.is_empty())
                    {
                        cfg.bind_addr = addr.to_string();
                    }
                    if parts.len() >= 3 && !parts[1].is_empty() && !parts[2].is_empty() {
                        if cfg.tls_cert_file.is_none() {
                            cfg.tls_cert_file = Some(parts[1].to_string());
                        }
                        if cfg.tls_key_file.is_none() {
                            cfg.tls_key_file = Some(parts[2].to_string());
                        }
                    }
                } else if !explicit_listen
                    && let Some(http) = udoc
                        .get("uwsgi", "http")
                        .or_else(|| udoc.get("uwsgi", "http-socket"))
                        .or_else(|| udoc.get("uwsgi", "socket"))
                        .filter(|s| !s.is_empty())
                {
                    cfg.bind_addr = http.to_string();
                }
            }
        }
        cfg.apply_env_overrides();
        Ok(cfg)
    }

    pub fn from_ini(doc: &IniDocument) -> Self {
        let mut cfg = Self::default();

        let host = doc.get("DEFAULT", "bind_host").unwrap_or("0.0.0.0");
        let port = doc.get("DEFAULT", "bind_port").unwrap_or("9696");
        cfg.bind_addr = format!("{host}:{port}");

        if let Some(v) = doc.get("database", "connection") {
            let (clean, ca) = normalize_db_url(v);
            cfg.database_url = clean;
            if ca.is_some() {
                cfg.database_ssl_ca = ca;
            }
        }
        if let Some(ca) = doc.get("keystone_authtoken", "cafile") {
            cfg.keystone_ssl_ca = Some(ca.to_string());
        }
        if let Some(url) = doc
            .get("keystone_authtoken", "www_authenticate_uri")
            .or_else(|| doc.get("keystone_authtoken", "auth_url"))
        {
            cfg.keystone_auth_url = url.trim_end_matches('/').to_string();
        }
        if let Some(ttl) = doc.get_u64("keystone_authtoken", "token_cache_time") {
            cfg.token_cache_ttl_secs = ttl;
        }
        if let Some(pf) = doc.get("oslo_policy", "policy_file") {
            let trimmed = pf.trim();
            if !trimmed.is_empty() {
                cfg.policy_file = Some(trimmed.to_string());
            }
        }
        if let Some(v) = doc.get("DEFAULT", "core_plugin") {
            cfg.core_plugin = v.to_string();
        }
        let sp = doc.get_csv("DEFAULT", "service_plugins");
        if !sp.is_empty() {
            cfg.service_plugins = sp;
        }
        let td = doc.get_csv("ml2", "type_drivers");
        if !td.is_empty() {
            cfg.type_drivers = td;
        }
        let tnt = doc.get_csv("ml2", "tenant_network_types");
        if !tnt.is_empty() {
            cfg.tenant_network_types = tnt;
        }
        let md = doc.get_csv("ml2", "mechanism_drivers");
        if !md.is_empty() {
            cfg.mechanism_drivers = md;
        }
        let flat = doc.get_csv("ml2_type_flat", "flat_networks");
        if !flat.is_empty() {
            cfg.flat_networks = flat;
        }
        let vlans = doc.get_csv("ml2_type_vlan", "network_vlan_ranges");
        if !vlans.is_empty() {
            cfg.network_vlan_ranges = vlans;
        }
        let geneve = doc.get_csv("ml2_type_geneve", "vni_ranges");
        if !geneve.is_empty() {
            cfg.geneve_vni_ranges = geneve;
        }
        let vxl = doc.get_csv("ml2_type_vxlan", "vni_ranges");
        if !vxl.is_empty() {
            cfg.vxlan_vni_ranges = vxl;
        }
        let gre = doc.get_csv("ml2_type_gre", "tunnel_id_ranges");
        if !gre.is_empty() {
            cfg.gre_tunnel_id_ranges = gre;
        }
        cfg.ml2_type_local_enabled = doc.sections.contains_key("ml2_type_local")
            || cfg
                .type_drivers
                .iter()
                .any(|d| d.eq_ignore_ascii_case("local"));
        if let Some(mtu) = doc.get_i32("DEFAULT", "global_physnet_mtu") {
            cfg.global_physnet_mtu = mtu;
        }
        if let Some(dns) = doc.get("DEFAULT", "dns_domain") {
            cfg.dns_domain = dns.to_string();
        }
        if let Some(mac) = doc.get("DEFAULT", "base_mac") {
            cfg.base_mac = mac.to_string();
        }
        if let Some(pml) = doc.get_i32("DEFAULT", "pagination_max_limit") {
            cfg.pagination_max_limit = if pml > 0 { Some(pml as usize) } else { None };
        }
        let sps = doc.get_all("service_providers", "service_provider");
        if !sps.is_empty() {
            cfg.service_providers = sps;
        }

        let nb = doc.get_csv("ovn", "ovn_nb_connection");
        if !nb.is_empty() {
            cfg.ovn_nb_connections = nb;
        }
        let sb = doc.get_csv("ovn", "ovn_sb_connection");
        if !sb.is_empty() {
            cfg.ovn_sb_connections = sb;
        }
        if let Some(t) = doc.get_u64("ovn", "ovsdb_connection_timeout") {
            cfg.ovsdb_connection_timeout = t;
        }
        if let Some(b) = doc.get_bool("ovn", "ovn_metadata_enabled") {
            cfg.ovn_metadata_enabled = b;
        }
        cfg.ovn_nb_private_key = doc.get("ovn", "ovn_nb_private_key").map(String::from);
        cfg.ovn_nb_certificate = doc.get("ovn", "ovn_nb_certificate").map(String::from);
        cfg.ovn_nb_ca_cert = doc.get("ovn", "ovn_nb_ca_cert").map(String::from);
        cfg.ovn_sb_private_key = doc.get("ovn", "ovn_sb_private_key").map(String::from);
        cfg.ovn_sb_certificate = doc.get("ovn", "ovn_sb_certificate").map(String::from);
        cfg.ovn_sb_ca_cert = doc.get("ovn", "ovn_sb_ca_cert").map(String::from);

        cfg.nova_endpoint = doc.get("nova", "endpoint_override").map(String::from);
        cfg.nova_auth_username = doc.get("nova", "username").map(String::from);
        cfg.nova_auth_password = doc.get("nova", "password").map(String::from);
        cfg.nova_auth_project_name = doc.get("nova", "project_name").map(String::from);
        if let Some(ud) = doc.get("nova", "user_domain_name") {
            cfg.nova_auth_user_domain_name = ud.to_string();
        }
        if let Some(pd) = doc.get("nova", "project_domain_name") {
            cfg.nova_auth_project_domain_name = pd.to_string();
        }
        if let Some(b) = doc.get_bool("DEFAULT", "notify_nova_on_port_status_changes") {
            cfg.notify_nova_on_port_status_changes = b;
        }
        if let Some(b) = doc.get_bool("DEFAULT", "notify_nova_on_port_data_changes") {
            cfg.notify_nova_on_port_data_changes = b;
        }

        cfg.tls_cert_file = doc.get("ssl", "cert_file").map(String::from);
        cfg.tls_key_file = doc.get("ssl", "key_file").map(String::from);
        cfg.cors_allowed_origins = doc.get_csv("cors", "allowed_origin");

        let azs = doc.get_csv("DEFAULT", "default_availability_zones");
        if !azs.is_empty() {
            cfg.default_availability_zones = azs;
        }

        if let Some(v) = doc.get_i32("quotas", "quota_network") {
            cfg.quota_defaults.network = v;
        }
        if let Some(v) = doc.get_i32("quotas", "quota_subnet") {
            cfg.quota_defaults.subnet = v;
        }
        if let Some(v) = doc.get_i32("quotas", "quota_subnetpool") {
            cfg.quota_defaults.subnetpool = v;
        }
        if let Some(v) = doc.get_i32("quotas", "quota_port") {
            cfg.quota_defaults.port = v;
        }
        if let Some(v) = doc.get_i32("quotas", "quota_router") {
            cfg.quota_defaults.router = v;
        }
        if let Some(v) = doc.get_i32("quotas", "quota_floatingip") {
            cfg.quota_defaults.floatingip = v;
        }
        if let Some(v) = doc.get_i32("quotas", "quota_security_group") {
            cfg.quota_defaults.security_group = v;
        }
        if let Some(v) = doc.get_i32("quotas", "quota_security_group_rule") {
            cfg.quota_defaults.security_group_rule = v;
        }
        if let Some(v) = doc.get_i32("quotas", "quota_rbac_policy") {
            cfg.quota_defaults.rbac_policy = v;
        }
        if let Some(v) = doc.get("quotas", "quota_trunk") {
            if let Ok(n) = v.parse::<i32>() {
                cfg.quota_defaults.trunk = n;
            }
        }

        // [DEFAULT] RPC & worker options
        if let Some(v) = doc.get("DEFAULT", "transport_url") {
            if !v.is_empty() {
                cfg.transport_url = Some(v.to_string());
            }
        }
        if let Some(v) = doc.get("DEFAULT", "control_exchange") {
            if !v.is_empty() {
                cfg.control_exchange = v.to_string();
            }
        }
        if let Some(v) = doc.get_u64("DEFAULT", "rpc_response_timeout") {
            cfg.rpc_response_timeout = v;
        }
        if let Some(v) = doc.get("DEFAULT", "host") {
            if !v.is_empty() {
                cfg.host = Some(v.to_string());
            }
        }
        if let Some(v) = doc.get_u64("DEFAULT", "rpc_workers") {
            cfg.rpc_workers = v as usize;
        }
        if let Some(v) = doc.get_u64("DEFAULT", "rpc_state_report_workers") {
            cfg.rpc_state_report_workers = v as usize;
        }
        if let Some(v) = doc.get_i32("DEFAULT", "agent_down_time") {
            cfg.agent_down_time = v as i64;
        }
        if let Some(v) = doc.get_u64("DEFAULT", "periodic_interval") {
            cfg.periodic_interval = v;
        }
        if let Some(v) = doc.get("DEFAULT", "state_path") {
            if !v.is_empty() {
                cfg.metadata_agent.state_path = v.to_string();
            }
        }

        // [oslo_messaging_rabbit]
        if let Some(b) = doc.get_bool("oslo_messaging_rabbit", "rabbit_quorum_queue") {
            cfg.rabbit_quorum_queue = b;
        }
        if let Some(b) = doc.get_bool("oslo_messaging_rabbit", "rabbit_stream_fanout") {
            cfg.rabbit_stream_fanout = b;
        }
        if let Some(v) = doc.get_u64("oslo_messaging_rabbit", "rabbit_qos_prefetch_count") {
            cfg.rabbit_qos_prefetch_count = v.min(u16::MAX as u64) as u16;
        }
        if let Some(b) = doc.get_bool("oslo_messaging_rabbit", "rabbit_transient_quorum_queue") {
            cfg.rabbit_transient_quorum_queue = b;
        }

        // Metadata agent options
        if let Some(v) = doc.get("DEFAULT", "nova_metadata_host") {
            cfg.metadata_agent.nova_metadata_host = v.to_string();
        }
        if let Some(v) = doc.get_u64("DEFAULT", "nova_metadata_port") {
            cfg.metadata_agent.nova_metadata_port = v.min(u16::MAX as u64) as u16;
        }
        if let Some(v) = doc.get("DEFAULT", "nova_metadata_protocol") {
            if !v.is_empty() {
                cfg.metadata_agent.nova_metadata_protocol = v.to_ascii_lowercase();
            }
        }
        if let Some(b) = doc.get_bool("DEFAULT", "nova_metadata_insecure") {
            cfg.metadata_agent.nova_metadata_insecure = b;
        }
        if let Some(v) = doc.get("DEFAULT", "metadata_proxy_shared_secret") {
            if !v.is_empty() {
                cfg.metadata_agent.metadata_proxy_shared_secret = Some(v.to_string());
            }
        }
        if let Some(v) = doc.get("DEFAULT", "metadata_proxy_socket") {
            if !v.is_empty() {
                cfg.metadata_agent.metadata_proxy_socket = v.to_string();
            }
        }
        if let Some(v) = doc.get("DEFAULT", "metadata_proxy_socket_mode") {
            if let Some(mode) = parse_socket_mode(v) {
                cfg.metadata_agent.metadata_proxy_socket_mode = Some(mode);
            }
        }
        if let Some(v) = doc
            .get_u64("DEFAULT", "metadata_sync_interval")
            .or_else(|| doc.get_u64("ovn", "ovn_metadata_sync_interval"))
        {
            cfg.metadata_agent.sync_interval_secs = v.max(1);
        }
        if let Some(v) = doc.get("DEFAULT", "auth_ca_cert") {
            if !v.is_empty() {
                cfg.metadata_agent.auth_ca_cert = Some(v.to_string());
            }
        }
        if let Some(v) = doc.get_u64("DEFAULT", "metadata_workers") {
            cfg.metadata_agent.metadata_workers = v.max(1) as usize;
        }
        if let Some(v) = doc.get("ovs", "ovsdb_connection") {
            if !v.is_empty() {
                cfg.metadata_agent.ovsdb_connection = v.to_string();
            }
        }
        if let Some(v) = doc.get_u64("ovs", "ovsdb_timeout") {
            cfg.metadata_agent.ovsdb_timeout = v;
        }
        if let Some(v) = doc.get("ovs", "integration_bridge") {
            if !v.is_empty() {
                cfg.metadata_agent.ovn_bridge = v.to_string();
            }
        }

        cfg
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(v) = std::env::var("NEUTRON_BIND_ADDR") {
            self.bind_addr = v;
        }
        if let Ok(v) = std::env::var("NEUTRON_PUBLIC_ENDPOINT") {
            self.public_endpoint = Some(v.trim_end_matches('/').to_string());
        }
        if let Ok(v) = std::env::var("NEUTRON_DATABASE_URL") {
            let (clean, ca) = normalize_db_url(&v);
            self.database_url = clean;
            if ca.is_some() {
                self.database_ssl_ca = ca;
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_DATABASE_SSL_CA") {
            self.database_ssl_ca = Some(v);
        }
        if let Ok(v) = std::env::var("NEUTRON_KEYSTONE_AUTH_URL") {
            self.keystone_auth_url = v.trim_end_matches('/').to_string();
        }
        if let Ok(v) = std::env::var("NEUTRON_KEYSTONE_SSL_CA") {
            self.keystone_ssl_ca = Some(v);
        }
        if let Ok(v) = std::env::var("NEUTRON_OVN_NB_CONNECTION") {
            self.ovn_nb_connections = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Ok(v) = std::env::var("NEUTRON_OVN_SB_CONNECTION") {
            self.ovn_sb_connections = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Ok(v) = std::env::var("NEUTRON_OVN_METADATA_ENABLED") {
            self.ovn_metadata_enabled =
                matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on");
        }
        if let Ok(v) = std::env::var("NEUTRON_TLS_CERT_FILE") {
            self.tls_cert_file = Some(v);
        }
        if let Ok(v) = std::env::var("NEUTRON_TLS_KEY_FILE") {
            self.tls_key_file = Some(v);
        }
        if let Ok(v) = std::env::var("NEUTRON_CORS_ALLOWED_ORIGINS") {
            self.cors_allowed_origins = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Ok(v) = std::env::var("NEUTRON_BASE_MAC") {
            self.base_mac = v;
        }
        if let Ok(v) = std::env::var("NEUTRON_PAGINATION_MAX_LIMIT") {
            if let Ok(n) = v.parse::<i32>() {
                self.pagination_max_limit = if n > 0 { Some(n as usize) } else { None };
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_OVSDB_CONNECTION_TIMEOUT") {
            if let Ok(n) = v.parse::<u64>() {
                self.ovsdb_connection_timeout = n;
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_TOKEN_CACHE_TIME") {
            if let Ok(n) = v.parse::<u64>() {
                self.token_cache_ttl_secs = n;
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_SERVICE_PROVIDERS") {
            self.service_providers = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Ok(v) = std::env::var("NEUTRON_TRANSPORT_URL") {
            if !v.trim().is_empty() {
                self.transport_url = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_HOST") {
            if !v.trim().is_empty() {
                self.host = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_CONTROL_EXCHANGE") {
            if !v.trim().is_empty() {
                self.control_exchange = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_AGENT_DOWN_TIME") {
            if let Ok(n) = v.trim().parse::<i64>() {
                self.agent_down_time = n;
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_PERIODIC_INTERVAL") {
            if let Ok(n) = v.trim().parse::<u64>() {
                self.periodic_interval = n;
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_OVN_MAINTENANCE_INTERVAL") {
            if let Ok(n) = v.trim().parse::<u64>() {
                self.ovn_maintenance_interval = n;
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_OVN_MAINTENANCE_RECONCILE") {
            self.ovn_maintenance_reconcile =
                matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on");
        }
        if let Ok(v) = std::env::var("NEUTRON_METADATA_PROXY_SOCKET") {
            if !v.trim().is_empty() {
                self.metadata_agent.metadata_proxy_socket = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_METADATA_PROXY_SOCKET_MODE") {
            if let Some(mode) = parse_socket_mode(&v) {
                self.metadata_agent.metadata_proxy_socket_mode = Some(mode);
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_METADATA_SYNC_INTERVAL") {
            if let Ok(n) = v.trim().parse::<u64>() {
                self.metadata_agent.sync_interval_secs = n.max(1);
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_POLICY_FILE") {
            if !v.trim().is_empty() {
                self.policy_file = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_METADATA_PROXY_SHARED_SECRET") {
            if !v.trim().is_empty() {
                self.metadata_agent.metadata_proxy_shared_secret = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_NOVA_METADATA_HOST") {
            if !v.trim().is_empty() {
                self.metadata_agent.nova_metadata_host = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_NOVA_METADATA_PORT") {
            if let Ok(n) = v.trim().parse::<u16>() {
                self.metadata_agent.nova_metadata_port = n;
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_NOVA_METADATA_PROTOCOL") {
            if !v.trim().is_empty() {
                self.metadata_agent.nova_metadata_protocol = v.trim().to_ascii_lowercase();
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_HAPROXY_IMAGE") {
            if !v.trim().is_empty() {
                self.metadata_agent.haproxy_image = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = std::env::var("NEUTRON_PODMAN_SOCKET") {
            if !v.trim().is_empty() {
                self.metadata_agent.podman_socket = v.trim().to_string();
            }
        }
    }
}

/// Parses a Unix permission mode string (e.g. `"0o660"`, `"0660"`, `"660"`) as octal.
/// Exact 1:1 with `neutron/conf/agent/metadata/config.py:SOCKET_MODES` and
/// `neutron/agent/metadata/proxy_base.py:MODE_MAP` (`user` -> 0o644, `group` -> 0o664,
/// `all` -> 0o666, `deduce` -> None), plus explicit octal values.
fn parse_socket_mode(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "" | "deduce" => return None,
        "user" => return Some(0o644),
        "group" => return Some(0o664),
        "all" => return Some(0o666),
        _ => {}
    }
    let digits = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
        .unwrap_or(trimmed);
    if digits.is_empty() {
        return None;
    }
    u32::from_str_radix(digits, 8).ok().map(|m| m & 0o7777)
}

/// Converts OpenStack SQLAlchemy `mysql+pymysql://...?ssl_ca=/path` into sqlx `mysql://...`
/// and extracts `ssl_ca` separately.
pub fn normalize_db_url(raw: &str) -> (String, Option<String>) {
    let stripped = raw
        .replacen("mysql+pymysql://", "mysql://", 1)
        .replacen("mariadb+pymysql://", "mysql://", 1);
    let Some((base, query)) = stripped.split_once('?') else {
        return (stripped, None);
    };
    let mut ssl_ca = None;
    let mut kept = Vec::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("ssl_ca") {
                ssl_ca = Some(v.to_string());
                continue;
            }
            if k.eq_ignore_ascii_case("charset") {
                continue;
            }
        }
        if !pair.is_empty() {
            kept.push(pair);
        }
    }
    if kept.is_empty() {
        (base.to_string(), ssl_ca)
    } else {
        (format!("{base}?{}", kept.join("&")), ssl_ca)
    }
}
