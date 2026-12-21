use neutron_db::ipam::{allocate_ip_from_pools, default_subnet_pool, generate_mac};
use std::collections::HashSet;

#[test]
fn generates_valid_openstack_mac_address() {
    let mac = generate_mac();
    assert!(mac.starts_with("fa:16:3e:"));
    assert_eq!(mac.len(), 17);
}

#[test]
fn computes_default_pool_and_allocates_next_free_ip() {
    let (gw, start, end) = default_subnet_pool("10.99.0.0/29", None).unwrap();
    assert_eq!(gw.as_deref(), Some("10.99.0.1"));
    assert_eq!(start, "10.99.0.2");
    assert_eq!(end, "10.99.0.6");

    let mut used = HashSet::new();
    used.insert("10.99.0.2".to_string());
    let ip = allocate_ip_from_pools(&[(start, end)], &used, gw.as_deref()).unwrap();
    assert_eq!(ip, "10.99.0.3");
}
