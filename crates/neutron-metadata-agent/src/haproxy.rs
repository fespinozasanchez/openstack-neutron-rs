//! Pure-Rust HAProxy metadata proxy configuration renderer matching live
//! `/var/lib/neutron/kolla/ovn-metadata-proxy/<network_id>.conf`.

use std::fmt::Write as _;

pub const OVN_METADATA_NAMESPACE_PREFIX: &str = "ovnmeta-";
pub const OVN_METADATA_LISTEN_ADDR: &str = "169.254.169.254:80";

pub fn namespace_name(network_id: &str) -> String {
    format!("{OVN_METADATA_NAMESPACE_PREFIX}{network_id}")
}

/// Validates a network identifier before embedding in filenames or HAProxy config
/// (prevents newline / config injection and path traversal).
pub fn is_safe_network_id(network_id: &str) -> bool {
    !network_id.is_empty()
        && network_id.len() <= 64
        && network_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn render_haproxy_config(
    network_id: &str,
    metadata_proxy_socket: &str,
    pid_dir: &str,
    nbthread: usize,
) -> Option<String> {
    render_haproxy_config_with_mode(network_id, metadata_proxy_socket, pid_dir, nbthread, true)
}

pub fn render_haproxy_config_with_mode(
    network_id: &str,
    metadata_proxy_socket: &str,
    pid_dir: &str,
    nbthread: usize,
    daemon: bool,
) -> Option<String> {
    if !is_safe_network_id(network_id) {
        return None;
    }
    if metadata_proxy_socket.contains('\n') || metadata_proxy_socket.contains('\r') {
        return None;
    }
    let threads = nbthread.max(1);
    let (log_line, daemon_line) = if daemon {
        ("    log         /dev/log local0 info\n", "    daemon\n")
    } else {
        ("    log         stdout format raw local0 info\n", "")
    };
    let mut cfg = String::with_capacity(640);
    let _ = write!(
        cfg,
        "global\n\
         {log_line}\
         \x20   log-tag     haproxy-metadata-proxy-{network_id}\n\
         \x20   user        neutron\n\
         \x20   group       neutron\n\
         \x20   maxconn     1024\n\
         \x20   nbthread    {threads}\n\
         \x20   pidfile     {pid_dir}/{network_id}.pid.haproxy\n\
         {daemon_line}\
         \n\
         defaults\n\
         \x20   log global\n\
         \x20   mode http\n\
         \x20   option httplog\n\
         \x20   option dontlognull\n\
         \x20   option http-server-close\n\
         \x20   option forwardfor\n\
         \x20   retries                 3\n\
         \x20   timeout http-request    30s\n\
         \x20   timeout connect         30s\n\
         \x20   timeout client          32s\n\
         \x20   timeout server          32s\n\
         \x20   timeout http-keep-alive 30s\n\
         \n\
         listen listener\n\
         \x20   bind {OVN_METADATA_LISTEN_ADDR}\n\
         \x20   server metadata {metadata_proxy_socket}\n\
         \x20   http-request add-header X-OVN-Network-ID {network_id}\n"
    );
    Some(cfg)
}
