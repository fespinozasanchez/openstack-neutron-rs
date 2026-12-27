use crate::error::DbError;
use ipnet::IpNet;
use rand::Rng;
use std::collections::HashSet;
use std::net::IpAddr;

/// Generates a random OpenStack Neutron MAC address (`fa:16:3e:xx:xx:xx`).
pub fn generate_mac() -> String {
    let mut rng = rand::thread_rng();
    format!(
        "fa:16:3e:{:02x}:{:02x}:{:02x}",
        rng.r#gen::<u8>(),
        rng.r#gen::<u8>(),
        rng.r#gen::<u8>()
    )
}

/// Computes default gateway IP and allocation pool `(first_ip, last_ip)` for a CIDR.
pub fn default_subnet_pool(cidr: &str, explicit_gw: Option<&str>) -> Result<(Option<String>, String, String), DbError> {
    let net: IpNet = cidr
        .parse()
        .map_err(|_| DbError::BadRequest(format!("Invalid CIDR: {cidr}")))?;
    match net {
        IpNet::V4(v4) => {
            let mut hosts = v4.hosts();
            let first_host = hosts
                .next()
                .ok_or_else(|| DbError::BadRequest("CIDR too small for allocation".into()))?;
            let last_host = v4
                .hosts()
                .last()
                .ok_or_else(|| DbError::BadRequest("CIDR too small for allocation".into()))?;
            let gw = match explicit_gw {
                Some("") => None,
                Some(g) => Some(g.to_string()),
                None => Some(first_host.to_string()),
            };
            let pool_start = if gw.as_deref() == Some(&first_host.to_string()) {
                hosts.next().unwrap_or(first_host).to_string()
            } else {
                first_host.to_string()
            };
            Ok((gw, pool_start, last_host.to_string()))
        }
        IpNet::V6(v6) => {
            let mut hosts = v6.hosts();
            let first_host = hosts
                .next()
                .ok_or_else(|| DbError::BadRequest("IPv6 CIDR too small".into()))?;
            let gw = match explicit_gw {
                Some("") => None,
                Some(g) => Some(g.to_string()),
                None => Some(first_host.to_string()),
            };
            let pool_start = hosts.next().unwrap_or(first_host).to_string();
            let pool_end = v6.broadcast().to_string();
            Ok((gw, pool_start, pool_end))
        }
    }
}

/// Allocates the first free IP (IPv4 or IPv6) from `pools` (list of `(first_ip, last_ip)`)
/// excluding `used` and `gateway`.
pub fn allocate_ip_from_pools(
    pools: &[(String, String)],
    used: &HashSet<String>,
    gateway: Option<&str>,
) -> Result<String, DbError> {
    for (start_s, end_s) in pools {
        let Ok(start_addr) = start_s.parse::<IpAddr>() else {
            continue;
        };
        let Ok(end_addr) = end_s.parse::<IpAddr>() else {
            continue;
        };
        match (start_addr, end_addr) {
            (IpAddr::V4(start), IpAddr::V4(end)) => {
                let s_u32 = u32::from(start);
                let e_u32 = u32::from(end);
                for cur in s_u32..=e_u32 {
                    let ip = std::net::Ipv4Addr::from(cur).to_string();
                    if !used.contains(&ip) && gateway != Some(ip.as_str()) {
                        return Ok(ip);
                    }
                }
            }
            (IpAddr::V6(start), IpAddr::V6(end)) => {
                let mut cur = u128::from(start);
                let end_u128 = u128::from(end);
                while cur <= end_u128 {
                    let ip = std::net::Ipv6Addr::from(cur).to_string();
                    if !used.contains(&ip) && gateway != Some(ip.as_str()) {
                        return Ok(ip);
                    }
                    if cur == u128::MAX {
                        break;
                    }
                    cur += 1;
                }
            }
            _ => continue,
        }
    }
    Err(DbError::Conflict("No more IP addresses available in subnet allocation pools".into()))
}
